// Checks one token, rules T1 to T3, H1 to H4, K2, C1 to C15, D1 to D6 and P1 to P3.

import { Buffer } from "node:buffer";
import { verify as verifyRaw } from "node:crypto";
import { type Fields, type Json, parseObject } from "./json.ts";
import {
  type Algorithm,
  decodePart,
  isInteger,
  isSmallOrder,
  KID,
  mlDsaSignatureLength,
  type PublicKey,
  parseAlgorithm,
} from "./keys.ts";

const MAX_TOKEN_BYTES = 8192;
const MAX_SCOPES = 64;
const JKT_LENGTH = 43;
const JKT_BYTES = 32;
const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/;
const SCOPE = /^[\x21\x23-\x5b\x5d-\x7e]+$/;

export const PRINCIPAL_KINDS = ["interactive", "service"] as const;
export type PrincipalKind = (typeof PRINCIPAL_KINDS)[number];

/** Who is calling. An optional field that the token does not have is absent. */
export interface Claims {
  readonly iss: string;
  readonly aud: string;
  readonly sub: string;
  readonly client_id: string;
  readonly jti: string;
  readonly token_use: "access";
  readonly principal_kind: PrincipalKind;
  readonly tenant_id: string;
  readonly place_id?: string;
  readonly sid?: string;
  readonly membership_ver?: number;
  readonly auth_time?: number;
  readonly iat: number;
  readonly nbf: number;
  readonly exp: number;
  readonly scopes: readonly string[];
  readonly amr: readonly string[];
  readonly cnf_jkt?: string;
  readonly kid: string;
}

export interface Policy {
  readonly issuer: string;
  readonly audience: string;
  readonly allowed_principal_kinds: readonly PrincipalKind[];
  readonly required_tenant_id?: string;
  readonly required_place_id?: string;
  readonly clock_skew_secs: number;
  readonly max_token_lifetime_secs: number;
}

/**
 * The token is not valid. Answer with HTTP 401 and `invalid_token`.
 *
 * `reason` is a name from the contract, for your log only. Do not show it to the sender.
 */
export class Refused extends Error {
  override readonly name = "Refused";
  readonly reason: string;

  constructor(reason: string) {
    super("invalid token");
    this.reason = reason;
  }
}

/** A token whose text and header are in order. Nothing in it is trusted yet. */
export interface Envelope {
  readonly kid: string;
  readonly algorithm: Algorithm;
  readonly signed: Uint8Array<ArrayBuffer>;
  readonly signature: Uint8Array<ArrayBuffer>;
  readonly payload: Uint8Array;
}

export function openEnvelope(token: string): Envelope {
  require(token.length >= 1 && token.length <= MAX_TOKEN_BYTES, "token_size");
  const size = Buffer.byteLength(token);
  require(size <= MAX_TOKEN_BYTES, "token_size");
  const [first = "", second = "", third = "", ...more] = token.split(".");
  require(first !== "" && second !== "" && third !== "" && more.length === 0, "token_format");
  const header = decodePart(first);
  const payload = decodePart(second);
  const signature = decodePart(third);
  if (!header || !payload || !signature) throw new Refused("token_encoding");

  const fields = parseObject(header, true);
  if (!fields) throw new Refused("header_json");
  const [typ, alg, kid] = ["typ", "alg", "kid"].map((name) => fields.get(name));
  if (fields.size !== 3 || !isText(typ) || !isText(alg) || !isText(kid)) {
    throw new Refused("header_fields");
  }
  require(typ === "at+jwt", "header_typ");
  const algorithm = parseAlgorithm(alg);
  if (!algorithm) throw new Refused("header_alg");
  require(KID.test(kid), "header_kid");
  return {
    kid,
    algorithm,
    signed: new TextEncoder().encode(`${first}.${second}`),
    signature,
    payload,
  };
}

/** Rule K2. Enforces exact algorithm match, exact signature length, and small-order R rejection. */
export async function isSignedBy(envelope: Envelope, known: PublicKey): Promise<boolean> {
  if (envelope.algorithm !== known.algorithm) return false;
  const { signature, signed } = envelope;
  if (known.algorithm === "Ed25519") {
    if (signature.length !== 64 || isSmallOrder(signature.subarray(0, 32))) return false;
    return crypto.subtle.verify("Ed25519", await known.key, signature, signed);
  }
  if (signature.length !== mlDsaSignatureLength(known.algorithm)) return false;
  try {
    return verifyRaw(null, signed, known.key, signature);
  } catch {
    return false;
  }
}

/** Checks the payload. Call it only after the signature was checked. */
export function readClaims(envelope: Envelope, policy: Policy, now: number): Claims {
  const fields = parseObject(envelope.payload, true);
  if (!fields) throw new Refused("payload_json");

  const iss = required(fields, "iss", isText);
  require(iss === policy.issuer, "iss_mismatch");
  const aud = required(fields, "aud", isText);
  require(aud === policy.audience, "aud_mismatch");
  const token_use = required(fields, "token_use", isText);
  if (token_use !== "access") throw new Refused("token_use_mismatch");
  const principal_kind = required(fields, "principal_kind", isText);
  if (!isPrincipalKind(principal_kind)) throw new Refused("principal_kind_unknown");
  // The rules that depend on the kind.
  const forPerson = principal_kind === "interactive" ? required : optional;
  const forService = principal_kind === "service" ? required : optional;

  const client_id = required(fields, "client_id", isIdentifier);
  const jti = required(fields, "jti", isIdentifier);
  const sub = required(fields, "sub", isIdentifier);
  require(subjectFits(principal_kind, sub, client_id), "sub_kind_mismatch");
  const tenant_id = required(fields, "tenant_id", isUuid);
  const place_id = forPerson(fields, "place_id", isUuid);
  require(principal_kind !== "service" || !fields.has("sid"), "sid_forbidden");
  const sid = forPerson(fields, "sid", isIdentifier);
  const membership_ver = forPerson(fields, "membership_ver", isInteger);
  const scopes = forService(fields, "scopes", isScopes) ?? [];
  const amr = optional(fields, "amr", isIdentifiers) ?? [];
  const auth_time = forPerson(fields, "auth_time", isInteger);
  const iat = required(fields, "iat", isInteger);
  const nbf = required(fields, "nbf", isInteger);
  const exp = required(fields, "exp", isInteger);
  const cnf_jkt = optionalCnfJkt(fields);

  const latest = now + policy.clock_skew_secs;
  const earliest = now - policy.clock_skew_secs;
  require(iat <= nbf && nbf < exp, "time_order");
  require(exp - iat <= policy.max_token_lifetime_secs, "lifetime");
  require(iat <= latest, "iat_in_future");
  require(nbf <= latest, "nbf_in_future");
  require(exp > earliest, "expired");
  require(auth_time === undefined || auth_time <= latest, "auth_time_in_future");

  require(policy.allowed_principal_kinds.includes(principal_kind), "principal_kind_not_allowed");
  const { required_tenant_id = tenant_id, required_place_id = place_id } = policy;
  require(tenant_id === required_tenant_id, "tenant_id_mismatch");
  require(place_id === required_place_id, "place_id_mismatch");

  return {
    iss,
    aud,
    sub,
    client_id,
    jti,
    token_use,
    principal_kind,
    tenant_id,
    ...(place_id !== undefined && { place_id }),
    ...(sid !== undefined && { sid }),
    ...(membership_ver !== undefined && { membership_ver }),
    ...(auth_time !== undefined && { auth_time }),
    iat,
    nbf,
    exp,
    scopes,
    amr,
    ...(cnf_jkt !== undefined && { cnf_jkt }),
    kid: envelope.kid,
  };
}

type Check<T extends Json> = (value: Json | undefined) => value is T;

function require(condition: boolean, reason: string): void {
  if (!condition) throw new Refused(reason);
}

function required<T extends Json>(fields: Fields, name: string, fits: Check<T>): T {
  require(fields.has(name), `${name}_missing`);
  const value = fields.get(name);
  if (!fits(value)) throw new Refused(`${name}_invalid`);
  return value;
}

function optional<T extends Json>(fields: Fields, name: string, fits: Check<T>): T | undefined {
  return fields.has(name) ? required(fields, name, fits) : undefined;
}

/** Rule C15: optional `cnf: {"jkt": "<43-char canonical base64url SHA-256 thumbprint>"}`. */
function optionalCnfJkt(fields: Fields): string | undefined {
  if (!fields.has("cnf")) return undefined;
  const cnf = fields.get("cnf");
  if (!(cnf instanceof Map) || cnf.size !== 1) throw new Refused("cnf_invalid");
  const jkt = cnf.get("jkt");
  if (typeof jkt !== "string" || jkt.length !== JKT_LENGTH) throw new Refused("cnf_invalid");
  const decoded = decodePart(jkt);
  if (!decoded || decoded.length !== JKT_BYTES) throw new Refused("cnf_invalid");
  return jkt;
}

/** Rule C6. */
function subjectFits(kind: PrincipalKind, sub: string, clientId: string): boolean {
  if (kind === "service") return sub === `service:${clientId}`;
  return !sub.startsWith("service:");
}

function isText(value: unknown): value is string {
  return typeof value === "string";
}

function isPrincipalKind(value: string): value is PrincipalKind {
  return PRINCIPAL_KINDS.some((kind) => kind === value);
}

export function isUuid(value: unknown): value is string {
  return isText(value) && UUID.test(value);
}

function isIdentifier(value: unknown): value is string {
  return isText(value) && value !== "" && !/^ | $/.test(value) && ![...value].some(isControl);
}

function isControl(character: string): boolean {
  return character < " " || character === "\x7f";
}

function isScopes(value: unknown): value is string[] {
  const isScope = (item: unknown) => isText(item) && SCOPE.test(item);
  return Array.isArray(value) && value.length <= MAX_SCOPES && value.every(isScope);
}

function isIdentifiers(value: unknown): value is string[] {
  return Array.isArray(value) && value.every(isIdentifier);
}
