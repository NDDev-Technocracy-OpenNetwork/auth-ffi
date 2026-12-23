/**
 * Checks access tokens (Ed25519, ML-DSA-44, ML-DSA-65) in Bun and Node without runtime
 * dependencies.
 *
 * It follows the access token contract, version 3:
 * https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md
 *
 * An accepted token says who is calling. It does not say what the caller may do or whether the
 * session was revoked a minute ago: ask the auth service about that.
 *
 * @module
 */

import { BadKeySet, isInteger, type KeySet, parseKeySet } from "./keys.ts";
import { fetchFrom, isAllowedAddress, isValidCaPem, KeySource, KeysUnavailable } from "./source.ts";
import {
  type Claims,
  isSignedBy,
  isUuid,
  openEnvelope,
  type Policy,
  PRINCIPAL_KINDS,
  type PrincipalKind,
  Refused,
  readClaims,
} from "./token.ts";

export { type Claims, KeysUnavailable, type PrincipalKind, Refused };

/** Leave out a setting that is not needed. `null` and `undefined` are refused. */
export interface Settings {
  readonly issuer: string;
  readonly audience: string;
  readonly allowed_principal_kinds: readonly PrincipalKind[];
  readonly required_tenant_id?: string;
  readonly required_place_id?: string;
  /** From 0 to 300, 30 by default. */
  readonly clock_skew_secs?: number;
  /** From 1 to 3600, 3600 by default. */
  readonly max_token_lifetime_secs?: number;
  /** The text of the key set. Give either this or `jwks_uri`. */
  readonly jwks?: string;
  /** The address of the keys for access tokens, never of the keys for ID tokens. */
  readonly jwks_uri?: string;
  /** Optional PEM-encoded root CA certificate(s) for `jwks_uri`. Falls back to `AUTH_CA_CERT`. */
  readonly tls_ca_pem?: string;
  /** The age at which the keys are loaded again, 300 by default. */
  readonly jwks_refresh_interval_secs?: number;
  /** How long the keys work while loading fails, 3600 by default. */
  readonly jwks_hard_ttl_secs?: number;
  /** How often an unknown key id may start a load, from 30 to 3600, 30 by default. */
  readonly unknown_kid_refresh_cooldown_secs?: number;
}

/** Checks access tokens. One verifier serves the whole process. */
export class Verifier {
  readonly #policy: Policy;
  readonly #keys: KeySet["keys"] | KeySource;

  /** Refuses settings that are not understood. This does not use the network. */
  constructor(settings: Settings) {
    check(settings);
    const { jwks, jwks_uri, tls_ca_pem, jwks_hard_ttl_secs: hardTtl = 3600 } = settings;
    this.#policy = {
      ...settings,
      allowed_principal_kinds: [...settings.allowed_principal_kinds],
      clock_skew_secs: settings.clock_skew_secs ?? 30,
      max_token_lifetime_secs: settings.max_token_lifetime_secs ?? 3600,
    };
    this.#keys =
      jwks_uri === undefined
        ? readKeys(jwks ?? "")
        : new KeySource(() => fetchFrom(jwks_uri, undefined, tls_ca_pem), {
            refreshMs: 1000 * (settings.jwks_refresh_interval_secs ?? Math.min(300, hardTtl)),
            hardTtlMs: 1000 * hardTtl,
            cooldownMs: 1000 * (settings.unknown_kid_refresh_cooldown_secs ?? 30),
          });
  }

  /**
   * Says who is calling, or throws {@link Refused} or {@link KeysUnavailable}.
   *
   * It uses the keys it has and loads new ones in the background. It only waits for the network
   * when there are no usable keys: on the first call, or after a long time without calls.
   * It waits for one load and not longer than 5 seconds.
   */
  async verify(token: string): Promise<Claims> {
    const keys = this.#keys instanceof KeySource ? await this.#keys.current() : this.#keys;
    const envelope = openEnvelope(token);
    const known = keys.get(envelope.kid);
    if (!known) {
      if (this.#keys instanceof KeySource) this.#keys.refresh();
      throw new Refused("key_unknown");
    }
    if (!(await isSignedBy(envelope, known))) throw new Refused("signature");
    return readClaims(envelope, this.#policy, Math.floor(Date.now() / 1000));
  }
}

function readKeys(jwks: string): KeySet["keys"] {
  try {
    return parseKeySet(new TextEncoder().encode(jwks)).keys;
  } catch (error) {
    if (error instanceof BadKeySet) throw new TypeError(`jwks: ${error.message}`);
    throw error;
  }
}

/** Refuses a setting that is unknown, missing or wrong: it could switch a check off. */
function check(settings: Settings): void {
  const given = new Map<string, unknown>(Object.entries(settings));
  const take = (name: string, needed: boolean, fits: (value: unknown) => boolean, rule: string) => {
    if (given.has(name) ? !fits(given.get(name)) : needed) {
      throw new TypeError(`${name} must be ${rule}`);
    }
    given.delete(name);
  };
  const isText = (value: unknown) => typeof value === "string" && value !== "";
  const isKind = (value: unknown) => PRINCIPAL_KINDS.some((kind) => kind === value);
  const number = (name: string, lowest: number, highest: number) =>
    take(
      name,
      false,
      (value) => isInteger(value) && lowest <= value && value <= highest,
      `an integer from ${lowest} to ${highest}`,
    );

  const { jwks_hard_ttl_secs: hardTtl = 3600 } = settings;
  if (given.has("jwks") === given.has("jwks_uri")) {
    throw new TypeError("give either jwks or jwks_uri");
  }
  take("issuer", true, isText, "a string that is not empty");
  take("audience", true, isText, "a string that is not empty");
  take(
    "allowed_principal_kinds",
    true,
    (value) => Array.isArray(value) && value.length > 0 && value.every(isKind),
    `a list with any of ${PRINCIPAL_KINDS.join(", ")}`,
  );
  take("required_tenant_id", false, isUuid, "a lowercase UUID");
  take("required_place_id", false, isUuid, "a lowercase UUID");
  take("jwks", false, isText, "the text of a key set");
  const isAddress = (value: unknown) => typeof value === "string" && isAllowedAddress(value);
  take("jwks_uri", false, isAddress, "an https address");
  take("tls_ca_pem", false, isValidCaPem, "PEM-encoded X.509 certificate(s)");
  number("clock_skew_secs", 0, 300);
  number("max_token_lifetime_secs", 1, 3600);
  number("jwks_hard_ttl_secs", 1, 86400);
  number("jwks_refresh_interval_secs", 1, hardTtl);
  number("unknown_kid_refresh_cooldown_secs", 30, 3600);
  const [unknown] = given.keys();
  if (unknown !== undefined) throw new TypeError(`unknown setting ${unknown}`);
}
