// Every token and key set of the shared Contract v3 test vectors. Runs in Bun and in Node.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { generateKeyPairSync, sign as signRaw, type webcrypto } from "node:crypto";
import { test } from "node:test";
import { type Claims, Refused, type Settings, Verifier } from "../src/index.ts";
import { BadKeySet, mayBeReplaced, parseKeySet } from "../src/keys.ts";
import { at, JWKS, KEY_SETS, reasonOf, SETTINGS, TOKENS } from "./support.ts";

const bytes = (text: string) => new TextEncoder().encode(text);

test("there are v3 vectors", () => {
  assert.equal(TOKENS.contract_version, 3);
  assert.equal(KEY_SETS.contract_version, 3);
  assert.equal(TOKENS.tokens.length, 382);
  assert.ok(KEY_SETS.key_sets.length > 0);
});

test("every token in ../../vectors/tokens.json", async () => {
  for (const { name, policy, token, accept, claims, reason, why } of TOKENS.tokens) {
    const settings = TOKENS.policies[policy];
    assert.ok(settings, `missing policy ${policy} for ${name}`);
    const verifier = new Verifier({ ...settings, jwks: JWKS });
    const answer = await at(TOKENS.now, () => verifier.verify(token)).catch((error) => {
      assert.ok(error instanceof Refused, `${name}: ${error}`);
      assert.equal(error.message, "invalid token");
      return error.reason;
    });
    assert.deepEqual(answer, accept ? claims : reason, `${name}: ${why}`);
  }
});

test("every key set in ../../vectors/jwks-cases.json", () => {
  for (const { name, jwks, accept, kids, reason, why } of KEY_SETS.key_sets) {
    let answer: string | string[];
    try {
      answer = [...parseKeySet(bytes(jwks)).keys.keys()].sort();
    } catch (error) {
      assert.ok(error instanceof BadKeySet, `${name}: ${error}`);
      answer = error.message;
    }
    assert.deepEqual(answer, accept ? kids?.toSorted() : reason, `${name}: ${why}`);
  }
});

test("every replacement of a key set", () => {
  assert.ok(KEY_SETS.replacements.length > 0);
  for (const { name, current, next, accept, why } of KEY_SETS.replacements) {
    const answer = mayBeReplaced(parseKeySet(bytes(current)), parseKeySet(bytes(next)));
    assert.equal(answer, accept, `${name}: ${why}`);
  }
});

test("S1 non-finite, overflowing, and deeply nested JWKS are rejected as jwks_json", () => {
  const validKey =
    '{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"}';
  const badSets = [
    `{"note":1e400,"keys":[${validKey}]}`,
    `{"note":-1e400,"keys":[${validKey}]}`,
    `{"note":1e309,"keys":[${validKey}]}`,
    `{"note":${"1".repeat(400)},"keys":[${validKey}]}`,
    `{"note":Infinity,"keys":[${validKey}]}`,
    `{"note":-Infinity,"keys":[${validKey}]}`,
    `{"note":NaN,"keys":[${validKey}]}`,
    `${"[".repeat(10_000)}${"]".repeat(10_000)}`,
  ];
  for (const jwks of badSets) {
    assert.throws(
      () => parseKeySet(bytes(jwks)),
      (error: unknown) => error instanceof BadKeySet && error.message === "jwks_json",
      jwks.slice(0, 60),
    );
  }
});

// A version of Bun or Node that accepts such a signature must not change the answer.
test("R of small order does not depend on the runtime", async () => {
  const verifier = new Verifier({ ...SETTINGS, jwks: JWKS });
  const { verify } = crypto.subtle;
  crypto.subtle.verify = async () => true;
  try {
    const cases = TOKENS.tokens.filter(({ name }) => name.startsWith("signature_r_of_small_order"));
    assert.equal(cases.length, 14);
    for (const { name, token } of cases) {
      const answer = at(TOKENS.now, () => verifier.verify(token));
      assert.equal(await reasonOf(answer), "signature", name);
    }
  } finally {
    crypto.subtle.verify = verify;
  }
});

test("any changed character spoils Ed25519 and ML-DSA tokens", async () => {
  const verifier = new Verifier({ ...SETTINGS, jwks: JWKS });
  const byName = new Map(TOKENS.tokens.map((entry) => [entry.name, entry.token]));
  for (const name of ["person", "person_mldsa44", "person_mldsa65"]) {
    const token = byName.get(name) ?? "";
    assert.ok(token, `missing ${name}`);
    await at(TOKENS.now, () => verifier.verify(token));
    // Sample every byte of Ed25519 tokens and evenly across large ML-DSA tokens.
    const step = token.length > 1000 ? 37 : 1;
    for (let i = 0; i < token.length; i += step) {
      const changed = token.slice(0, i) + (token[i] === "A" ? "B" : "A") + token.slice(i + 1);
      assert.ok(
        await reasonOf(at(TOKENS.now, () => verifier.verify(changed))),
        `${name} character ${i}`,
      );
    }
  }
});

test("a long string in JWKS parses all 4 keys", () => {
  const long = JSON.stringify({ long: "\n".repeat(100_000), ...JSON.parse(JWKS) });
  assert.equal(parseKeySet(bytes(long)).keys.size, 4);
});

test("freshly generated ML-DSA-44 and ML-DSA-65 tokens verify end to end", async () => {
  const b64 = (data: Uint8Array | string) => Buffer.from(data).toString("base64url");
  for (const [alg, keyType, rawLen] of [
    ["ML-DSA-44", "ml-dsa-44", 1312],
    ["ML-DSA-65", "ml-dsa-65", 1952],
  ] as const) {
    const pair = generateKeyPairSync(keyType);
    const spki = pair.publicKey.export({ format: "der", type: "spki" });
    const rawPub = spki.subarray(spki.length - rawLen);
    const localJwks = JSON.stringify({
      keys: [
        {
          kty: "AKP",
          alg,
          use: "sig",
          key_ops: ["verify"],
          kid: `${keyType}-local`,
          pub: b64(rawPub),
        },
      ],
    });
    const header = b64(JSON.stringify({ alg, typ: "at+jwt", kid: `${keyType}-local` }));
    const payload = b64(
      JSON.stringify({
        iss: "https://issuer.example.test",
        aud: "https://api.example.test",
        sub: "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01",
        client_id: "web",
        jti: "01a29c49-73a1-711e-b277-d8afbb4b2522",
        token_use: "access",
        principal_kind: "interactive",
        tenant_id: "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
        place_id: "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01",
        sid: "session-1",
        membership_ver: 7,
        auth_time: 1799999000,
        iat: 1799999990,
        nbf: 1799999990,
        exp: 1800000900,
        cnf: { jkt: "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" },
      }),
    );
    const input = `${header}.${payload}`;
    const sig = signRaw(null, bytes(input), pair.privateKey);
    const token = `${input}.${b64(sig)}`;

    const verifier = new Verifier({ ...SETTINGS, jwks: localJwks });
    const claims = await at(TOKENS.now, () => verifier.verify(token));
    assert.equal(claims.kid, `${keyType}-local`);
    assert.equal(claims.cnf_jkt, "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I");
  }
});

test("service tenant and time boundaries", async () => {
  const byName = new Map(TOKENS.tokens.map((entry) => [entry.name, entry.token]));
  const serviceToken = byName.get("service") ?? "";
  const personToken = byName.get("person") ?? "";
  assert.ok(serviceToken && personToken);

  const matching = new Verifier({
    ...SETTINGS,
    jwks: JWKS,
    required_tenant_id: "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
  });
  const svcClaims = await at(TOKENS.now, () => matching.verify(serviceToken));
  assert.equal(svcClaims.principal_kind, "service");

  const mismatching = new Verifier({
    ...SETTINGS,
    jwks: JWKS,
    required_tenant_id: "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b02",
  });
  assert.equal(
    await reasonOf(at(TOKENS.now, () => mismatching.verify(serviceToken))),
    "tenant_id_mismatch",
  );

  // Freshly signed service token without tenant_id must fail with tenant_id_missing.
  const pair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const localJwks = JSON.stringify({
    keys: [{ kty: "OKP", crv: "Ed25519", kid: "svc-test-1", x: pubJwk.x }],
  });
  const b64 = (data: Uint8Array | string) => Buffer.from(data).toString("base64url");
  const header = b64(JSON.stringify({ alg: "EdDSA", typ: "at+jwt", kid: "svc-test-1" }));
  const baseClaims = {
    iss: "https://issuer.example.test",
    aud: "https://api.example.test",
    sub: "service:worker",
    client_id: "worker",
    jti: "01a29c49-73a1-711e-b277-d8afbb4b2522",
    token_use: "access",
    principal_kind: "service",
    scopes: ["metrics:read"],
    iat: 1799999990,
    nbf: 1799999990,
    exp: 1800000900,
  };
  const sign = async (payload: Record<string, unknown>) => {
    const input = `${header}.${b64(JSON.stringify(payload))}`;
    const sig = await crypto.subtle.sign("Ed25519", pair.privateKey, bytes(input));
    return `${input}.${b64(new Uint8Array(sig))}`;
  };

  const localVerifier = new Verifier({ ...SETTINGS, jwks: localJwks });
  const withTenant = await sign({
    ...baseClaims,
    tenant_id: "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
  });
  const localClaims = await at(TOKENS.now, () => localVerifier.verify(withTenant));
  assert.equal(localClaims.principal_kind, "service");
  const withoutTenant = await sign(baseClaims);
  assert.equal(
    await reasonOf(at(TOKENS.now, () => localVerifier.verify(withoutTenant))),
    "tenant_id_missing",
  );

  // Exact exp/nbf/iat clock skew boundaries and > 8 KiB / empty token checks.
  const nbf = 1799999990;
  const exp = 1800000900;
  for (const [policyName, now, want] of [
    ["no_tolerance", nbf - 1, "iat_in_future"],
    ["no_tolerance", nbf, undefined],
    ["no_tolerance", exp - 1, undefined],
    ["no_tolerance", exp, "expired"],
    ["default", nbf - 31, "iat_in_future"],
    ["default", nbf - 30, undefined],
    ["default", exp + 29, undefined],
    ["default", exp + 30, "expired"],
  ] as const) {
    const policy = TOKENS.policies[policyName];
    assert.ok(policy);
    const verifier = new Verifier({ ...policy, jwks: JWKS });
    assert.equal(await reasonOf(at(now, () => verifier.verify(personToken))), want);
  }

  const defaultVerifier = new Verifier({ ...SETTINGS, jwks: JWKS });
  for (const bad of ["", "a".repeat(8193)]) {
    assert.equal(await reasonOf(at(TOKENS.now, () => defaultVerifier.verify(bad))), "token_size");
  }
});

test("RFC 7515 and RFC 8725 edge cases", async () => {
  const pair = (await crypto.subtle.generateKey("Ed25519", true, [
    "sign",
    "verify",
  ])) as webcrypto.CryptoKeyPair;
  const pubJwk = await crypto.subtle.exportKey("jwk", pair.publicKey);
  const localJwks = JSON.stringify({
    keys: [{ kty: "OKP", crv: "Ed25519", kid: "svc-test-1", x: pubJwk.x }],
  });
  const b64 = (data: Uint8Array | string) => Buffer.from(data).toString("base64url");
  const sign = async (header: Record<string, unknown>, payload: Record<string, unknown>) => {
    const input = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
    const sig = await crypto.subtle.sign("Ed25519", pair.privateKey, bytes(input));
    return `${input}.${b64(new Uint8Array(sig))}`;
  };
  const stdHeader = { alg: "EdDSA", typ: "at+jwt", kid: "svc-test-1" };
  const baseClaims = {
    iss: "https://issuer.example.test",
    aud: "https://api.example.test",
    sub: "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01",
    client_id: "web",
    jti: "01a29c49-73a1-711e-b277-d8afbb4b2522",
    token_use: "access",
    principal_kind: "interactive",
    tenant_id: "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
    place_id: "2c4e6a80-1357-49bd-a246-8ace01234567",
    sid: "sess-1",
    membership_ver: 1,
    auth_time: 1800000000,
    iat: 1800000000,
    nbf: 1800000060,
    exp: 1800000900,
  };
  const verifier = new Verifier({ ...SETTINGS, jwks: localJwks });

  // Oversized tokens (64 KiB, 4 MiB, crafted unknown-kid + invalid base64, multi-byte UTF-8)
  // must fail with token_size before base64 decoding or key lookup.
  const unknownHdr = b64(JSON.stringify({ alg: "EdDSA", typ: "at+jwt", kid: "unknown-kid" }));
  for (const huge of [
    "a".repeat(65_536),
    "a".repeat(4 * 1024 * 1024),
    `${unknownHdr}.${"!".repeat(65_536)}.sig`,
    "\u00e9".repeat(4097),
  ]) {
    assert.equal(await reasonOf(at(1800000060, () => verifier.verify(huge))), "token_size");
  }

  // Independent iat / nbf / exp skew boundaries at default clock_skew_secs = 30.
  const skewToken = await sign(stdHeader, baseClaims);
  for (const [now, want] of [
    [1799999969, "iat_in_future"],
    [1799999970, "nbf_in_future"],
    [1800000029, "nbf_in_future"],
    [1800000030, undefined],
    [1800000929, undefined],
    [1800000930, "expired"],
  ] as const) {
    assert.equal(await reasonOf(at(now, () => verifier.verify(skewToken))), want, `@ ${now}`);
  }

  // Independent auth_time skew boundary (30s accepted, 31s refused).
  const authTimeToken = await sign(stdHeader, {
    ...baseClaims,
    nbf: 1800000000,
    auth_time: 1800000060,
  });
  assert.equal(
    await reasonOf(at(1800000029, () => verifier.verify(authTimeToken))),
    "auth_time_in_future",
  );
  assert.equal(await reasonOf(at(1800000030, () => verifier.verify(authTimeToken))), undefined);

  // RFC 7515 crit/x5u/zip, case-sensitive alg, malformed kid, exact iss, and strict lowercase UUIDs.
  const cases: [string, Record<string, unknown>, Record<string, unknown>, string][] = [
    ["crit_exp", { ...stdHeader, crit: ["exp"] }, baseClaims, "header_fields"],
    [
      "x5u",
      { ...stdHeader, x5u: "https://attacker.example/cert.pem" },
      baseClaims,
      "header_fields",
    ],
    ["zip_def", { ...stdHeader, zip: "DEF" }, baseClaims, "header_fields"],
    ["alg_lower", { ...stdHeader, alg: "eddsa" }, baseClaims, "header_alg"],
    ["alg_upper", { ...stdHeader, alg: "EDDSA" }, baseClaims, "header_alg"],
    ["alg_ed25519_lower", { ...stdHeader, alg: "ed25519" }, baseClaims, "header_alg"],
    ["kid_empty", { ...stdHeader, kid: "" }, baseClaims, "header_kid"],
    ["kid_65", { ...stdHeader, kid: "a".repeat(65) }, baseClaims, "header_kid"],
    ["kid_non_ascii", { ...stdHeader, kid: "svc-\u00e9" }, baseClaims, "header_kid"],
    ["kid_newline", { ...stdHeader, kid: "svc-1\n" }, baseClaims, "header_kid"],
    ["kid_nul", { ...stdHeader, kid: "svc-1\u0000" }, baseClaims, "header_kid"],
    [
      "iss_slash",
      stdHeader,
      { ...baseClaims, iss: "https://issuer.example.test/" },
      "iss_mismatch",
    ],
    ["iss_case", stdHeader, { ...baseClaims, iss: "https://ISSUER.EXAMPLE.TEST" }, "iss_mismatch"],
    [
      "tenant_upper",
      stdHeader,
      { ...baseClaims, tenant_id: "0B9D6C1E-52F4-4C0A-8A57-1D3E5F7A9B01" },
      "tenant_id_invalid",
    ],
    [
      "tenant_compact",
      stdHeader,
      { ...baseClaims, tenant_id: "0b9d6c1e52f44c0a8a571d3e5f7a9b01" },
      "tenant_id_invalid",
    ],
    [
      "place_upper",
      stdHeader,
      { ...baseClaims, place_id: "2C4E6A80-1357-49BD-A246-8ACE01234567" },
      "place_id_invalid",
    ],
    [
      "place_non_hex",
      stdHeader,
      { ...baseClaims, place_id: "2c4e6a80-1357-49bd-a246-8ace0123456z" },
      "place_id_invalid",
    ],
  ];
  for (const [name, header, payload, expected] of cases) {
    const token = await sign(header, payload);
    assert.equal(await reasonOf(at(1800000060, () => verifier.verify(token))), expected, name);
  }
});

// What the compiler has to accept and refuse.
export const typed: Settings = { ...SETTINGS, jwks: JWKS };
// @ts-expect-error A setting must be absent, not undefined.
export const untyped: Settings = { ...SETTINGS, jwks: JWKS, required_tenant_id: undefined };
export const kind = (claims: Claims): "interactive" | "service" => claims.principal_kind;
export const cnf = (claims: Claims): string | undefined => claims.cnf_jkt;
