/**
 * Minimal protected HTTP service following the 6-env contract:
 *   PORT            - listen port (default: 8080)
 *   AUTH_ISSUER     - expected token issuer (`iss`)
 *   AUTH_AUDIENCE   - expected token audience (`aud`)
 *   AUTH_JWKS_URL   - HTTPS (or local loopback HTTP) JWKS endpoint for access tokens
 *   AUTH_CA_CERT    - optional PEM root CA path or inline PEM for TLS 1.3 requests
 *   AUTH_ME_URL     - optional revocation/session check endpoint (`GET` with Bearer token)
 *
 * Routes:
 *   GET /healthz    -> 200 text/plain "ok"
 *   GET /protected  -> 200 JSON { sub, tenant_id, place_id, principal_kind }
 *                      401 JSON { error: "invalid_token" }
 *                      503 JSON { error: "keys_unavailable" | "auth_unavailable" }
 *
 * Runs identically in Bun 1.5+ and Node 24+ without runtime dependencies.
 */

import { readFileSync } from "node:fs";
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { request as httpsRequest } from "node:https";
import type { AddressInfo } from "node:net";
import { resolve } from "node:path";
import process from "node:process";
import { fileURLToPath } from "node:url";
import {
  type Claims,
  KeysUnavailable,
  Refused,
  type Settings,
  Verifier,
} from "../../bindings/typescript/src/index.ts";

const DEFAULT_PORT = 8080;
const DEFAULT_ME_TIMEOUT_MS = 5000;

export interface ServiceConfig {
  readonly port: number;
  readonly issuer: string;
  readonly audience: string;
  readonly jwksUrl: string;
  readonly tlsCaPem?: string;
  readonly meUrl?: string;
}

export interface ServiceOptions {
  readonly jwks_refresh_interval_secs?: number;
  readonly jwks_hard_ttl_secs?: number;
  readonly unknown_kid_refresh_cooldown_secs?: number;
  readonly meTimeoutMs?: number;
}

export interface RunningService {
  readonly server: Server;
  readonly port: number;
  readonly url: string;
  close(): Promise<void>;
}

export function loadConfig(vars: Record<string, string | undefined>): ServiceConfig {
  const portRaw = vars.PORT?.trim();
  const port = portRaw === undefined || portRaw === "" ? DEFAULT_PORT : Number(portRaw);
  if (!Number.isInteger(port) || port < 0 || port > 65_535) {
    throw new TypeError("PORT must be an integer from 0 to 65535");
  }
  const issuer = requireEnv(vars, "AUTH_ISSUER");
  const audience = requireEnv(vars, "AUTH_AUDIENCE");
  const jwksUrl = requireEnv(vars, "AUTH_JWKS_URL");

  const caRaw = vars.AUTH_CA_CERT?.trim();
  const tlsCaPem =
    caRaw === undefined || caRaw === ""
      ? undefined
      : caRaw.includes("-----BEGIN CERTIFICATE-----")
        ? caRaw
        : readFileSync(caRaw, "utf8");

  const meRaw = vars.AUTH_ME_URL?.trim();
  const meUrl = meRaw === undefined || meRaw === "" ? undefined : validateMeUrl(meRaw);

  return {
    port,
    issuer,
    audience,
    jwksUrl,
    ...(tlsCaPem !== undefined && { tlsCaPem }),
    ...(meUrl !== undefined && { meUrl }),
  };
}

function requireEnv(vars: Record<string, string | undefined>, name: string): string {
  const value = vars[name]?.trim();
  if (!value) throw new TypeError(`${name} is required`);
  return value;
}

function validateMeUrl(raw: string): string {
  const parsed = URL.parse(raw);
  if (!parsed) throw new TypeError("AUTH_ME_URL must be an https (or loopback http) URL");
  if (parsed.username !== "" || parsed.password !== "" || parsed.hash !== "") {
    throw new TypeError("AUTH_ME_URL must be an https (or loopback http) URL");
  }
  const local = parsed.hostname === "localhost" || /^(127\.[\d.]+|\[::1\])$/.test(parsed.hostname);
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && local)) {
    throw new TypeError("AUTH_ME_URL must use https (or http on loopback)");
  }
  return raw;
}

/** Requires a single `Authorization: Bearer <token>` header with a non-empty token. */
export function extractBearerToken(rawHeaders: readonly string[]): string | undefined {
  let headerValue: string | undefined;
  let count = 0;
  for (let i = 0; i < rawHeaders.length; i += 2) {
    if (rawHeaders[i]?.toLowerCase() === "authorization") {
      count += 1;
      headerValue = rawHeaders[i + 1];
    }
  }
  if (count !== 1 || headerValue === undefined || !headerValue.startsWith("Bearer ")) {
    return undefined;
  }
  const token = headerValue.slice("Bearer ".length);
  return token.length > 0 && !/\s/.test(token) ? token : undefined;
}

type MeResult = "active" | "revoked" | "unavailable";

async function checkRevocation(
  meUrl: string,
  token: string,
  tlsCaPem: string | undefined,
  timeoutMs: number,
): Promise<MeResult> {
  const url = new URL(meUrl);
  return new Promise<MeResult>((resolveResult) => {
    let settled = false;
    const finish = (outcome: MeResult) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      resolveResult(outcome);
    };

    const headers = { authorization: `Bearer ${token}` };
    const onResponse = (response: IncomingMessage) => {
      const status = response.statusCode ?? 0;
      response.resume();
      response.on("error", () => finish("unavailable"));
      if (status >= 200 && status < 300) {
        finish("active");
      } else if (status === 401 || status === 403) {
        finish("revoked");
      } else {
        finish("unavailable");
      }
      request.destroy();
    };

    const request =
      url.protocol === "https:"
        ? httpsRequest(
            url,
            {
              method: "GET",
              headers,
              agent: false,
              minVersion: "TLSv1.3",
              rejectUnauthorized: true,
              ...(tlsCaPem !== undefined && { ca: tlsCaPem }),
            },
            onResponse,
          )
        : httpRequest(url, { method: "GET", headers, agent: false }, onResponse);

    const timer = setTimeout(() => {
      finish("unavailable");
      request.destroy();
    }, timeoutMs);

    request.on("error", () => finish("unavailable"));
    request.end();
  });
}

function sendJson(
  response: ServerResponse,
  status: number,
  body: Record<string, unknown>,
  extraHeaders?: Record<string, string>,
): void {
  const payload = JSON.stringify(body);
  response.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "cache-control": "no-store",
    ...extraHeaders,
  });
  response.end(payload);
}

export function createProtectedServer(config: ServiceConfig, options: ServiceOptions = {}): Server {
  const settings: Settings = {
    issuer: config.issuer,
    audience: config.audience,
    allowed_principal_kinds: ["interactive", "service"],
    jwks_uri: config.jwksUrl,
    ...(config.tlsCaPem !== undefined && { tls_ca_pem: config.tlsCaPem }),
    ...(options.jwks_refresh_interval_secs !== undefined && {
      jwks_refresh_interval_secs: options.jwks_refresh_interval_secs,
    }),
    ...(options.jwks_hard_ttl_secs !== undefined && {
      jwks_hard_ttl_secs: options.jwks_hard_ttl_secs,
    }),
    ...(options.unknown_kid_refresh_cooldown_secs !== undefined && {
      unknown_kid_refresh_cooldown_secs: options.unknown_kid_refresh_cooldown_secs,
    }),
  };
  const verifier = new Verifier(settings);
  const meTimeoutMs = options.meTimeoutMs ?? DEFAULT_ME_TIMEOUT_MS;

  return createServer((request, response) => {
    void handleRequest(request, response, verifier, config, meTimeoutMs);
  });
}

async function handleRequest(
  request: IncomingMessage,
  response: ServerResponse,
  verifier: Verifier,
  config: ServiceConfig,
  meTimeoutMs: number,
): Promise<void> {
  const path = URL.parse(request.url ?? "/", "http://localhost")?.pathname;

  if (request.method === "GET" && path === "/healthz") {
    response.writeHead(200, { "content-type": "text/plain; charset=utf-8" });
    response.end("ok");
    return;
  }

  if (request.method === "GET" && path === "/protected") {
    const token = extractBearerToken(request.rawHeaders);
    if (!token) {
      sendJson(response, 401, { error: "invalid_token" }, { "www-authenticate": "Bearer" });
      return;
    }

    let claims: Claims;
    try {
      claims = await verifier.verify(token);
    } catch (error) {
      if (error instanceof KeysUnavailable) {
        sendJson(response, 503, { error: "keys_unavailable" });
        return;
      }
      if (error instanceof Refused) {
        // Log the contract reason internally; never send it to the caller.
        console.warn(`access token refused: ${error.reason}`);
        sendJson(response, 401, { error: "invalid_token" }, { "www-authenticate": "Bearer" });
        return;
      }
      sendJson(response, 500, { error: "internal_error" });
      return;
    }

    if (config.meUrl !== undefined) {
      const state = await checkRevocation(config.meUrl, token, config.tlsCaPem, meTimeoutMs);
      if (state === "revoked") {
        sendJson(response, 401, { error: "invalid_token" }, { "www-authenticate": "Bearer" });
        return;
      }
      if (state === "unavailable") {
        sendJson(response, 503, { error: "auth_unavailable" });
        return;
      }
    }

    sendJson(response, 200, {
      sub: claims.sub,
      tenant_id: claims.tenant_id,
      place_id: claims.place_id ?? null,
      principal_kind: claims.principal_kind,
    });
    return;
  }

  sendJson(response, 404, { error: "not_found" });
}

export async function startProtectedService(
  vars: Record<string, string | undefined>,
  options: ServiceOptions = {},
): Promise<RunningService> {
  const config = loadConfig(vars);
  const server = createProtectedServer(config, options);
  await new Promise<void>((resolveListen, rejectListen) => {
    server.once("error", rejectListen);
    server.listen(config.port, "127.0.0.1", () => {
      server.off("error", rejectListen);
      resolveListen();
    });
  });
  const port = (server.address() as AddressInfo).port;
  return {
    server,
    port,
    url: `http://127.0.0.1:${port}`,
    close: () =>
      new Promise<void>((resolveClose) => {
        server.close(() => resolveClose());
        server.closeAllConnections();
      }),
  };
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const service = await startProtectedService(process.env);
  console.log(`protected service listening on ${service.url}`);
  const shutdown = () => {
    void service.close().then(() => process.exit(0));
  };
  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}
