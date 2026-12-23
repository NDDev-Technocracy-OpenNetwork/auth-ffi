// Holds the current keys and loads new ones over strict TLS 1.3.

import { Buffer } from "node:buffer";
import { X509Certificate } from "node:crypto";
import { readFileSync } from "node:fs";
import { request as httpRequest, type IncomingMessage } from "node:http";
import { request as httpsRequest } from "node:https";
import { env } from "node:process";
import { BadKeySet, type KeySet, MAX_KEY_SET_BYTES, mayBeReplaced, parseKeySet } from "./keys.ts";

const FETCH_TIMEOUT_MS = 5000;
/** The longest pause after failed loads, without its random part. */
const MAX_PAUSE_MS = 30_000;
const MAX_TLS_CA_PEM_BYTES = 65_536;
const PEM_CERT_BLOCK = /-----BEGIN CERTIFICATE-----[\s\S]*?-----END CERTIFICATE-----/g;

/** There are no usable keys, so nothing is known about the token. Answer with HTTP 503. */
export class KeysUnavailable extends Error {
  override readonly name = "KeysUnavailable";

  constructor() {
    super("access token keys are unavailable");
  }
}

export interface Limits {
  readonly refreshMs: number;
  readonly hardTtlMs: number;
  readonly cooldownMs: number;
}

/**
 * Loads keys in the background, one load at a time. An unknown key id starts a load at most once per
 * cooldown, and after a failed load there is a growing pause.
 */
export class KeySource {
  readonly #fetch: () => Promise<Uint8Array>;
  readonly #limits: Limits;
  readonly #clock: () => number;
  #set: KeySet | undefined;
  #loadedAt = 0;
  #finishedAt = Number.NEGATIVE_INFINITY;
  #failures = 0;
  #pause = 0;
  #loading: Promise<void> | undefined;

  constructor(
    fetch: () => Promise<Uint8Array>,
    limits: Limits,
    clock: () => number = () => performance.now(),
  ) {
    this.#fetch = fetch;
    this.#limits = limits;
    this.#clock = clock;
  }

  /** Returns the keys at once if there are usable ones, otherwise it waits for one load. */
  async current(): Promise<KeySet["keys"]> {
    if (!this.#youngerThan(this.#limits.refreshMs)) this.#startLoad(this.#pause);
    if (!this.#youngerThan(this.#limits.hardTtlMs)) await this.#loading;
    const set = this.#youngerThan(this.#limits.hardTtlMs);
    if (!set) throw new KeysUnavailable();
    return set.keys;
  }

  /** Loads in the background: a token named a key that is not among them. */
  refresh(): void {
    this.#startLoad(this.#limits.cooldownMs);
  }

  #startLoad(pause: number): void {
    const now = this.#clock();
    const requiredPause = Math.max(pause, this.#pause);
    if (this.#loading || now - this.#finishedAt < requiredPause) return;
    this.#loading = this.#load(now).finally(() => {
      this.#loading = undefined;
    });
  }

  #youngerThan(age: number): KeySet | undefined {
    return this.#clock() - this.#loadedAt < age ? this.#set : undefined;
  }

  async #load(startedAt: number): Promise<void> {
    try {
      const following = parseKeySet(await this.#fetch());
      if (this.#set && !mayBeReplaced(this.#set, following)) throw new BadKeySet("jwks_generation");
      this.#set = following;
      this.#loadedAt = startedAt;
      this.#failures = 0;
      this.#pause = 0;
    } catch (error) {
      this.#failures += 1;
      this.#pause = pauseAfter(this.#failures);
      const reason = error instanceof BadKeySet ? error.message : `jwks_unreachable: ${error}`;
      console.warn(`access token keys were not updated: ${reason}`);
    }
    this.#finishedAt = this.#clock();
  }
}

/**
 * At least 1, 2, 4, 8, 16 and then 30 seconds. The random part of up to 20 percent keeps many
 * verifiers from coming at the same moment.
 */
export function pauseAfter(failures: number): number {
  return Math.min(500 * 2 ** failures, MAX_PAUSE_MS) * (1 + Math.random() / 5);
}

/** Accepts https, and plain http only on this machine. */
export function isAllowedAddress(address: string): boolean {
  const url = URL.parse(address);
  if (!url) return false;
  if (url.username !== "" || url.password !== "" || url.hash !== "") return false;
  const local = url.hostname === "localhost" || /^(127\.[\d.]+|\[::1\])$/.test(url.hostname);
  return url.protocol === "https:" || (url.protocol === "http:" && local);
}

/** Checks that a PEM bundle holds at least one valid X.509 certificate and stays within size bounds. */
export function isValidCaPem(value: unknown): value is string {
  if (typeof value !== "string" || value.length === 0) return false;
  if (Buffer.byteLength(value) > MAX_TLS_CA_PEM_BYTES) return false;
  const blocks = value.match(PEM_CERT_BLOCK);
  if (!blocks || blocks.length === 0) return false;
  try {
    for (const block of blocks) {
      new X509Certificate(block);
    }
    return true;
  } catch {
    return false;
  }
}

/** Resolves explicit PEM or falls back to `AUTH_CA_CERT` (inline PEM or file path). */
export function resolveCaPem(explicitPem?: string): string | undefined {
  if (explicitPem !== undefined) return explicitPem;
  const configured = env.AUTH_CA_CERT?.trim();
  if (!configured) return undefined;
  const pem = configured.includes("-----BEGIN CERTIFICATE-----")
    ? configured
    : readFileSync(configured, "utf8");
  if (!isValidCaPem(pem)) {
    throw new TypeError("AUTH_CA_CERT must contain valid PEM-encoded X.509 certificate(s)");
  }
  return pem;
}

function parseContentLength(header: string | undefined): number | undefined {
  if (header === undefined) return undefined;
  const trimmed = header.trim();
  if (!/^\d+$/.test(trimmed)) return undefined;
  const parsed = Number(trimmed);
  return Number.isSafeInteger(parsed) ? parsed : Number.POSITIVE_INFINITY;
}

/**
 * Downloads a key set without following redirects.
 * HTTPS connections require TLS 1.3 (`minVersion: "TLSv1.3"`) and support custom root CAs via
 * `tlsCaPem` or the `AUTH_CA_CERT` environment variable.
 */
export async function fetchFrom(
  address: string,
  timeoutMs = FETCH_TIMEOUT_MS,
  tlsCaPem?: string,
): Promise<Uint8Array> {
  const url = URL.parse(address);
  if (!url || (url.protocol !== "https:" && url.protocol !== "http:")) {
    throw new Error("unsupported key set address");
  }
  const ca = url.protocol === "https:" ? resolveCaPem(tlsCaPem) : undefined;

  return new Promise<Uint8Array>((resolve, reject) => {
    let settled = false;
    const finish = (outcome: { ok: true; value: Uint8Array } | { ok: false; error: unknown }) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (outcome.ok) resolve(outcome.value);
      else reject(outcome.error);
    };

    const onResponse = (response: IncomingMessage) => {
      const status = response.statusCode ?? 0;
      if (status !== 200) {
        finish({ ok: false, error: new Error(`HTTP status ${status}`) });
        request.destroy();
        return;
      }
      const declared = parseContentLength(response.headers["content-length"]);
      if (declared !== undefined && declared > MAX_KEY_SET_BYTES) {
        finish({ ok: false, error: new Error("the answer is longer than a key set") });
        request.destroy();
        return;
      }

      const limit = MAX_KEY_SET_BYTES + 1;
      const chunks: Uint8Array[] = [];
      let size = 0;

      response.on("data", (chunk: Buffer | string) => {
        if (settled) return;
        const data = typeof chunk === "string" ? Buffer.from(chunk) : chunk;
        const take = Math.min(data.length, limit - size);
        chunks.push(take === data.length ? data : data.subarray(0, take));
        size += take;
        if (size >= limit) {
          finish({ ok: true, value: Buffer.concat(chunks, size) });
          request.destroy();
        }
      });

      response.on("end", () => {
        if (settled) return;
        if (!response.complete) {
          finish({ ok: false, error: new Error("truncated response") });
          return;
        }
        finish({ ok: true, value: Buffer.concat(chunks, size) });
      });

      response.on("error", (error) => {
        finish({ ok: false, error });
      });

      response.on("close", () => {
        if (!settled) finish({ ok: false, error: new Error("connection closed early") });
      });
    };

    const request =
      url.protocol === "https:"
        ? httpsRequest(
            url,
            {
              method: "GET",
              agent: false,
              minVersion: "TLSv1.3",
              rejectUnauthorized: true,
              ...(ca !== undefined && { ca }),
            },
            onResponse,
          )
        : httpRequest(url, { method: "GET", agent: false }, onResponse);

    const timer = setTimeout(() => {
      finish({ ok: false, error: new Error(`request timed out after ${timeoutMs}ms`) });
      request.destroy();
    }, timeoutMs);

    request.on("error", (error) => {
      finish({ ok: false, error });
    });

    request.end();
  });
}
