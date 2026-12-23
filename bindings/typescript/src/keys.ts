// Reads a set of public keys, rules S1 to S8 of the contract.

import { Buffer } from "node:buffer";
import { createPublicKey, type KeyObject, type webcrypto } from "node:crypto";
import { type Fields, parseObject } from "./json.ts";

export const MAX_KEY_SET_BYTES = 262144;
export const KID = /^[A-Za-z0-9._-]{1,64}$/;
const MAX_KEYS = 64;
const PRIVATE_PARTS = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"] as const;

export type Algorithm = "Ed25519" | "ML-DSA-44" | "ML-DSA-65";

const ML_DSA_PARAMS = {
  "ML-DSA-44": {
    pubLen: 1312,
    sigLen: 2420,
    // ASN.1 SPKI prefix for OID 2.16.840.1.101.3.4.3.17 (id-ml-dsa-44) + 1312-byte BIT STRING.
    spkiPrefix: Buffer.from("30820532300b06096086480165030403110382052100", "hex"),
  },
  "ML-DSA-65": {
    pubLen: 1952,
    sigLen: 3309,
    // ASN.1 SPKI prefix for OID 2.16.840.1.101.3.4.3.18 (id-ml-dsa-65) + 1952-byte BIT STRING.
    spkiPrefix: Buffer.from("308207b2300b0609608648016503040312038207a100", "hex"),
  },
} as const;

// The field and the constant of the Ed25519 curve.
const P = 2n ** 255n - 19n;
const D = modulo(-121665n * power(121666n, P - 2n));
// The heights of the points of small order: with such a key anybody can produce a signature, and
// libraries disagree about such an R.
const SMALL_ORDER = [
  0n,
  1n,
  P - 1n,
  littleEndian(
    Buffer.from("26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05", "hex"),
  ),
  littleEndian(
    Buffer.from("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a", "hex"),
  ),
];

/** The whole set is refused. The message is the reason from the contract. */
export class BadKeySet extends Error {}

export type PublicKey =
  | {
      readonly algorithm: "Ed25519";
      readonly material: string;
      readonly key: Promise<webcrypto.CryptoKey>;
    }
  | {
      readonly algorithm: "ML-DSA-44" | "ML-DSA-65";
      readonly material: string;
      readonly key: KeyObject;
    };

export interface KeySet {
  readonly keys: ReadonlyMap<string, PublicKey>;
  readonly generation: number | undefined;
}

/** Reads a JWK Set. A broken rule refuses the whole set. */
export function parseKeySet(data: Uint8Array): KeySet {
  const document = data.length <= MAX_KEY_SET_BYTES ? parseObject(data, false) : undefined;
  if (!document) throw new BadKeySet("jwks_json");

  const listed = document.get("keys");
  if (!Array.isArray(listed) || listed.length === 0 || listed.length > MAX_KEYS) {
    throw new BadKeySet("jwks_structure");
  }
  const entries = listed.filter((entry) => entry instanceof Map);
  const generation = document.get("generation");
  if (entries.length !== listed.length || !(generation === undefined || isInteger(generation))) {
    throw new BadKeySet("jwks_structure");
  }
  if (entries.some((entry) => PRIVATE_PARTS.some((part) => entry.has(part)))) {
    throw new BadKeySet("jwks_private_key");
  }

  const usable: [string, PublicKey][] = [];
  for (const entry of entries) {
    const algorithm = keyAlgorithm(entry);
    if (algorithm !== undefined) usable.push(readKey(entry, algorithm));
  }
  const keys = new Map(usable);
  if (keys.size !== usable.length) throw new BadKeySet("jwks_duplicate_kid");
  if (keys.size === 0) throw new BadKeySet("jwks_no_key");
  return { keys, generation };
}

/** Keeps an older edition of the set from coming back. */
export function mayBeReplaced(current: KeySet, following: KeySet): boolean {
  if (current.generation === undefined) return true;
  if (following.generation === undefined) return false;
  if (following.generation !== current.generation) {
    return following.generation > current.generation;
  }
  return (
    following.keys.size === current.keys.size &&
    [...current.keys].every(([kid, key]) => {
      const other = following.keys.get(kid);
      return other?.algorithm === key.algorithm && other.material === key.material;
    })
  );
}

/** Rule T3. The decoder is lenient, so the result is encoded again and compared. */
export function decodePart(text: string): Uint8Array<ArrayBuffer> | undefined {
  const data = Buffer.from(text, "base64url");
  return data.toString("base64url") === text ? new Uint8Array(data) : undefined;
}

/** Reads a JWS/JWK `alg` name. Both `EdDSA` and `Ed25519` mean Ed25519. */
export function parseAlgorithm(name: unknown): Algorithm | undefined {
  if (name === "EdDSA" || name === "Ed25519") return "Ed25519";
  if (name === "ML-DSA-44" || name === "ML-DSA-65") return name;
  return undefined;
}

/** Expected raw signature length in bytes for an ML-DSA algorithm. */
export function mlDsaSignatureLength(algorithm: "ML-DSA-44" | "ML-DSA-65"): number {
  return ML_DSA_PARAMS[algorithm].sigLen;
}

/** An integer from 0 to 2^53 - 1. */
export function isInteger(value: unknown): value is number {
  return Number.isSafeInteger(value) && Number(value) >= 0;
}

/** Rule S4: other keys are skipped, not refused. */
function keyAlgorithm(entry: Fields): Algorithm | undefined {
  if (entry.has("use") && entry.get("use") !== "sig") return undefined;
  if (entry.has("key_ops")) {
    const operations = entry.get("key_ops");
    if (!Array.isArray(operations) || operations.length !== 1 || operations[0] !== "verify") {
      return undefined;
    }
  }
  const kty = entry.get("kty");
  if (kty === "OKP") {
    if (entry.get("crv") !== "Ed25519") return undefined;
    if (entry.has("alg") && parseAlgorithm(entry.get("alg")) !== "Ed25519") return undefined;
    return "Ed25519";
  }
  if (kty === "AKP") {
    const algorithm = parseAlgorithm(entry.get("alg"));
    return algorithm === "ML-DSA-44" || algorithm === "ML-DSA-65" ? algorithm : undefined;
  }
  return undefined;
}

function readKey(entry: Fields, algorithm: Algorithm): [string, PublicKey] {
  const kid = entry.get("kid");
  if (typeof kid !== "string" || !KID.test(kid)) {
    throw new BadKeySet("jwks_invalid_key");
  }
  if (algorithm === "Ed25519") {
    const x = entry.get("x");
    const bytes = typeof x === "string" ? decodePart(x) : undefined;
    if (typeof x !== "string" || !bytes || !isStrongKey(bytes)) {
      throw new BadKeySet("jwks_invalid_key");
    }
    const key = crypto.subtle.importKey("raw", bytes, { name: "Ed25519" }, false, ["verify"]);
    return [kid, { algorithm, material: x, key }];
  }

  const pub = entry.get("pub");
  const bytes = typeof pub === "string" ? decodePart(pub) : undefined;
  const params = ML_DSA_PARAMS[algorithm];
  if (typeof pub !== "string" || !bytes || bytes.length !== params.pubLen) {
    throw new BadKeySet("jwks_invalid_key");
  }
  const spki = Buffer.concat([params.spkiPrefix, bytes]);
  try {
    const key = createPublicKey({ key: spki, format: "der", type: "spki" });
    return [kid, { algorithm, material: pub, key }];
  } catch {
    throw new BadKeySet("jwks_invalid_key");
  }
}

/** Rule S5 about `x`: the canonical encoding of a point that is not of small order. */
export function isStrongKey(key: Uint8Array): boolean {
  if (key.length !== 32) return false;
  const y = littleEndian(key) & (2n ** 255n - 1n);
  if (y >= P || isSmallOrder(key)) return false;
  // A point with this y exists if x^2 is a square (Euler's criterion).
  const xSquared = (y * y - 1n) * power(modulo(D * y * y + 1n), P - 2n);
  return power(modulo(xSquared), (P - 1n) / 2n) === 1n;
}

/** Whether these 32 bytes are any encoding of a point of small order. */
export function isSmallOrder(point: Uint8Array): boolean {
  return SMALL_ORDER.includes((littleEndian(point) & (2n ** 255n - 1n)) % P);
}

function littleEndian(bytes: Uint8Array): bigint {
  return BigInt(`0x${Buffer.from(bytes).reverse().toString("hex")}`);
}

function modulo(value: bigint): bigint {
  return ((value % P) + P) % P;
}

function power(base: bigint, exponent: bigint): bigint {
  let result = 1n;
  let square = base;
  for (let rest = exponent; rest > 0n; rest >>= 1n) {
    if (rest & 1n) result = (result * square) % P;
    square = (square * square) % P;
  }
  return result;
}
