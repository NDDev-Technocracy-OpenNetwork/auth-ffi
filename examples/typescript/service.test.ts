// Integration tests for the 6-env TypeScript protected service:
// - local TLS 1.3 JWKS + custom CA via AUTH_CA_CERT file
// - /healthz and /protected (interactive + service tokens, duplicate header rejection)
// - immediate session revocation via AUTH_ME_URL
// - hot key rotation (Ed25519 -> ML-DSA-65) without restarting the service
// - refusal of TLS 1.2-only JWKS servers

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { generateKeyPairSync, type KeyObject, sign as signRaw } from "node:crypto";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { request as httpRequest } from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import type { AddressInfo } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { test } from "node:test";
import { setTimeout as sleep } from "node:timers/promises";
import { makeTestPki } from "../../bindings/typescript/tests/tls_helper.ts";
import { extractBearerToken, startProtectedService } from "./protected_service.ts";

console.warn = () => {};

const ISSUER = "https://auth.example.test";
const AUDIENCE = "https://api.example.test";
const TENANT_ID = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01";
const PLACE_ID = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01";
const USER_SUB = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01";

const b64 = (data: Uint8Array | string) => Buffer.from(data).toString("base64url");

interface SigningKey {
  readonly kid: string;
  readonly alg: "EdDSA" | "ML-DSA-65";
  readonly privateKey: KeyObject;
  readonly jwk: Record<string, unknown>;
}

function makeEd25519Key(kid: string): SigningKey {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 32);
  return {
    kid,
    alg: "EdDSA",
    privateKey,
    jwk: {
      kty: "OKP",
      crv: "Ed25519",
      alg: "EdDSA",
      use: "sig",
      key_ops: ["verify"],
      kid,
      x: b64(rawPub),
    },
  };
}

function makeMlDsa65Key(kid: string): SigningKey {
  const { publicKey, privateKey } = generateKeyPairSync("ml-dsa-65");
  const spki = publicKey.export({ format: "der", type: "spki" });
  const rawPub = spki.subarray(spki.length - 1952);
  return {
    kid,
    alg: "ML-DSA-65",
    privateKey,
    jwk: {
      kty: "AKP",
      alg: "ML-DSA-65",
      use: "sig",
      key_ops: ["verify"],
      kid,
      pub: b64(rawPub),
    },
  };
}

function signAccessToken(key: SigningKey, overrides: Record<string, unknown> = {}): string {
  const now = Math.floor(Date.now() / 1000);
  const header = { alg: key.alg, typ: "at+jwt", kid: key.kid };
  const payload = {
    iss: ISSUER,
    aud: AUDIENCE,
    sub: USER_SUB,
    client_id: "web",
    jti: `jti-${key.kid}-${Math.random().toString(16).slice(2)}`,
    token_use: "access",
    principal_kind: "interactive",
    tenant_id: TENANT_ID,
    place_id: PLACE_ID,
    sid: "session-1",
    membership_ver: 3,
    auth_time: now - 60,
    iat: now - 5,
    nbf: now - 5,
    exp: now + 600,
    ...overrides,
  };
  const input = `${b64(JSON.stringify(header))}.${b64(JSON.stringify(payload))}`;
  const signature = signRaw(null, Buffer.from(input, "utf8"), key.privateKey);
  return `${input}.${b64(signature)}`;
}

async function listenHttps(server: HttpsServer): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

function stopHttps(server: HttpsServer): void {
  server.close();
  server.closeAllConnections();
}

function sendRawRequest(
  port: number,
  path: string,
  headers: Record<string, string | string[]> = {},
): Promise<{ status: number; body: string }> {
  return new Promise((resolve, reject) => {
    const req = httpRequest(
      { hostname: "127.0.0.1", port, path, method: "GET", headers, agent: false },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () =>
          resolve({ status: res.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }),
        );
      },
    );
    req.on("error", reject);
    req.end();
  });
}

test("extractBearerToken rejects missing, malformed, and duplicated Authorization headers", () => {
  assert.equal(extractBearerToken(["Authorization", "Bearer abc.def.ghi"]), "abc.def.ghi");
  assert.equal(extractBearerToken([]), undefined);
  assert.equal(extractBearerToken(["Authorization", "Bearer "]), undefined);
  assert.equal(extractBearerToken(["Authorization", "Basic abc"]), undefined);
  assert.equal(extractBearerToken(["Authorization", "Bearer a b"]), undefined);
  assert.equal(
    extractBearerToken(["Authorization", "Bearer first", "authorization", "Bearer second"]),
    undefined,
  );
});

test("protected service: TLS 1.3 JWKS, AUTH_ME_URL revocation, and hot Ed25519->ML-DSA-65 rotation", async () => {
  const pki = makeTestPki();
  const tempDir = mkdtempSync(join(tmpdir(), "oxi-service-test-"));
  const caPath = join(tempDir, "ca.pem");
  writeFileSync(caPath, pki.caPem, "utf8");

  const edKey = makeEd25519Key("ed-1");
  const mlKey = makeMlDsa65Key("mldsa65-2");

  let jwksBody = JSON.stringify({ generation: 1, keys: [edKey.jwk] });
  const revokedTokens = new Set<string>();
  let meHits = 0;
  let meForceUnavailable = false;

  const authServer = createHttpsServer(
    { key: pki.keyPem, cert: pki.certPem, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" },
    (request, response) => {
      if (request.url === "/.well-known/jwks.json") {
        response.writeHead(200, { "content-type": "application/json" });
        response.end(jwksBody);
        return;
      }
      if (request.url === "/me") {
        meHits += 1;
        if (meForceUnavailable) {
          response.writeHead(503).end();
          return;
        }
        const token = extractBearerToken(request.rawHeaders);
        if (!token || revokedTokens.has(token)) {
          response.writeHead(401, { "content-type": "application/json" });
          response.end('{"error":"revoked"}');
          return;
        }
        response.writeHead(200, { "content-type": "application/json" });
        response.end('{"active":true}');
        return;
      }
      response.writeHead(404).end();
    },
  );

  const authBase = await listenHttps(authServer);
  const service = await startProtectedService(
    {
      PORT: "0",
      AUTH_ISSUER: ISSUER,
      AUTH_AUDIENCE: AUDIENCE,
      AUTH_JWKS_URL: `${authBase}/.well-known/jwks.json`,
      AUTH_CA_CERT: caPath,
      AUTH_ME_URL: `${authBase}/me`,
    },
    { jwks_refresh_interval_secs: 1 },
  );

  try {
    // 1. /healthz returns 200 ok.
    const health = await sendRawRequest(service.port, "/healthz");
    assert.equal(health.status, 200);
    assert.equal(health.body, "ok");

    // 2. Missing Authorization returns 401 JSON { error }.
    const anon = await sendRawRequest(service.port, "/protected");
    assert.equal(anon.status, 401);
    assert.deepEqual(JSON.parse(anon.body), { error: "invalid_token" });

    // 3. Valid interactive Ed25519 token returns 200 JSON { sub, tenant_id, place_id, principal_kind }.
    const userToken = signAccessToken(edKey);
    const okRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${userToken}`,
    });
    assert.equal(okRes.status, 200);
    assert.deepEqual(JSON.parse(okRes.body), {
      sub: USER_SUB,
      tenant_id: TENANT_ID,
      place_id: PLACE_ID,
      principal_kind: "interactive",
    });

    // 4. Valid service token without place_id returns place_id: null.
    const now = Math.floor(Date.now() / 1000);
    const svcHeader = { alg: edKey.alg, typ: "at+jwt", kid: edKey.kid };
    const svcPayload = {
      iss: ISSUER,
      aud: AUDIENCE,
      sub: "service:worker",
      client_id: "worker",
      jti: "jti-svc-1",
      token_use: "access",
      principal_kind: "service",
      tenant_id: TENANT_ID,
      scopes: ["read:items"],
      iat: now - 5,
      nbf: now - 5,
      exp: now + 600,
    };
    const svcInput = `${b64(JSON.stringify(svcHeader))}.${b64(JSON.stringify(svcPayload))}`;
    const svcToken = `${svcInput}.${b64(signRaw(null, Buffer.from(svcInput), edKey.privateKey))}`;
    const svcRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${svcToken}`,
    });
    assert.equal(svcRes.status, 200);
    assert.deepEqual(JSON.parse(svcRes.body), {
      sub: "service:worker",
      tenant_id: TENANT_ID,
      place_id: null,
      principal_kind: "service",
    });

    // 5. Tampered token is rejected locally without touching AUTH_ME_URL.
    const hitsBeforeTamper = meHits;
    const tampered = `${userToken.slice(0, -1)}${userToken.endsWith("A") ? "B" : "A"}`;
    const tamperedRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${tampered}`,
    });
    assert.equal(tamperedRes.status, 401);
    assert.deepEqual(JSON.parse(tamperedRes.body), { error: "invalid_token" });
    assert.equal(meHits, hitsBeforeTamper);

    // 6. Revocation via AUTH_ME_URL immediately turns a cryptographically valid token into 401.
    revokedTokens.add(userToken);
    const revokedRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${userToken}`,
    });
    assert.equal(revokedRes.status, 401);
    assert.deepEqual(JSON.parse(revokedRes.body), { error: "invalid_token" });

    // 7. When AUTH_ME_URL is down (503), the service fails closed with 503.
    meForceUnavailable = true;
    const unavailRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${svcToken}`,
    });
    assert.equal(unavailRes.status, 503);
    assert.deepEqual(JSON.parse(unavailRes.body), { error: "auth_unavailable" });
    meForceUnavailable = false;

    // 8. Hot key rotation (Ed25519 -> ML-DSA-65) WITHOUT restarting the service!
    // Overlap phase (generation 2): publish both ed-1 and mldsa65-2.
    jwksBody = JSON.stringify({ generation: 2, keys: [edKey.jwk, mlKey.jwk] });
    const mlToken = signAccessToken(mlKey);

    // Wait past the 1s refresh interval so the next request triggers a background JWKS fetch.
    await sleep(1100);
    const triggerRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${svcToken}`,
    });
    assert.equal(triggerRes.status, 200);
    await sleep(150);

    // Now the brand-new ML-DSA-65 token verifies with zero restart!
    const mlRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${mlToken}`,
    });
    assert.equal(mlRes.status, 200);
    assert.deepEqual(JSON.parse(mlRes.body), {
      sub: USER_SUB,
      tenant_id: TENANT_ID,
      place_id: PLACE_ID,
      principal_kind: "interactive",
    });

    // Cutover phase (generation 3): retire ed-1, keeping only mldsa65-2.
    jwksBody = JSON.stringify({ generation: 3, keys: [mlKey.jwk] });
    await sleep(1100);
    const cutoverTrigger = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${mlToken}`,
    });
    assert.equal(cutoverTrigger.status, 200);
    await sleep(150);

    // mldsa65-2 continues to work; retired ed-1 is now refused as 401.
    const mlAfterCutover = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${mlToken}`,
    });
    assert.equal(mlAfterCutover.status, 200);
    const retiredRes = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${svcToken}`,
    });
    assert.equal(retiredRes.status, 401);
    assert.deepEqual(JSON.parse(retiredRes.body), { error: "invalid_token" });
  } finally {
    await service.close();
    stopHttps(authServer);
    rmSync(tempDir, { recursive: true, force: true });
  }
});

test("protected service refuses a TLS 1.2-only JWKS server with 503", async () => {
  const pki = makeTestPki();
  const edKey = makeEd25519Key("ed-tls12");
  let tls12Hits = 0;

  const tls12Server = createHttpsServer(
    { key: pki.keyPem, cert: pki.certPem, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" },
    (_, response) => {
      tls12Hits += 1;
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JSON.stringify({ generation: 1, keys: [edKey.jwk] }));
    },
  );
  const base = await listenHttps(tls12Server);
  const service = await startProtectedService({
    PORT: "0",
    AUTH_ISSUER: ISSUER,
    AUTH_AUDIENCE: AUDIENCE,
    AUTH_JWKS_URL: `${base}/.well-known/jwks.json`,
    AUTH_CA_CERT: pki.caPem,
  });

  try {
    const res = await sendRawRequest(service.port, "/protected", {
      authorization: `Bearer ${signAccessToken(edKey)}`,
    });
    assert.equal(res.status, 503);
    assert.deepEqual(JSON.parse(res.body), { error: "keys_unavailable" });
    assert.equal(tls12Hits, 0);
  } finally {
    await service.close();
    stopHttps(tls12Server);
  }
});
