// Loading the keys: changes, TLS 1.3 enforcement, TLS 1.2 refusal, custom CA, and backoff.

import assert from "node:assert/strict";
import { Buffer } from "node:buffer";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { createServer, type Server as HttpServer } from "node:http";
import { createServer as createHttpsServer, type Server as HttpsServer } from "node:https";
import { type AddressInfo, createServer as createTcpServer } from "node:net";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { env } from "node:process";
import { after, before, test } from "node:test";
import { setTimeout as sleep, setImmediate as turn } from "node:timers/promises";
import { KeysUnavailable, Verifier } from "../src/index.ts";
import { MAX_KEY_SET_BYTES } from "../src/keys.ts";
import { fetchFrom, KeySource, pauseAfter } from "../src/source.ts";
import { at, JWKS, reasonOf, SETTINGS, TOKENS } from "./support.ts";
import { makeTestPki } from "./tls_helper.ts";

console.warn = () => {};

function published(kids: string[], generation?: number): string {
  const x = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";
  const keys = kids.map((kid) => ({ kty: "OKP", crv: "Ed25519", kid, x }));
  return JSON.stringify({ ...(generation !== undefined && { generation }), keys });
}

/** A key server with its own clock. It can be down, or silent until the test lets it answer. */
class Server {
  text: string | undefined;
  loads = 0;
  seconds = 0;
  silence: Promise<void> | undefined;
  readonly source = new KeySource(
    async () => {
      this.loads += 1;
      await this.silence;
      if (this.text === undefined) throw new Error("down");
      return new TextEncoder().encode(this.text);
    },
    { refreshMs: 300_000, hardTtlMs: 3_600_000, cooldownMs: 30_000 },
    () => this.seconds * 1000,
  );

  constructor(text?: string) {
    this.text = text;
  }

  beSilent(): () => void {
    const { promise, resolve } = Promise.withResolvers<void>();
    this.silence = promise;
    return resolve;
  }

  /** The keys that a caller gets now. The background load finishes after that. */
  async kids(): Promise<string> {
    const keys = await this.source.current();
    await turn();
    return [...keys.keys()].join();
  }
}

test("first callers share one load", async () => {
  const server = new Server(published(["a"]));
  const answers = await Promise.all(Array.from({ length: 100 }, () => server.source.current()));
  assert.ok(answers.every((keys) => keys.has("a")));
  assert.equal(server.loads, 1);
});

test("a new key arrives in the background", async () => {
  const server = new Server(published(["a"]));
  await server.kids();
  server.text = published(["a", "b"]);
  server.seconds += 299;
  assert.equal(await server.kids(), "a");
  assert.equal(server.loads, 1);
  server.seconds += 1;
  const answer = server.beSilent();
  // The server does not answer, but nobody waits for it.
  assert.equal(await server.kids(), "a");
  answer();
  await turn();
  assert.equal(await server.kids(), "a,b");
  assert.equal(server.loads, 2);

  server.text = published(["b"]);
  server.seconds += 300;
  await server.kids();
  assert.equal(await server.kids(), "b");
});

test("a slow server gets one request at a time", async () => {
  const server = new Server(published(["a"]));
  const answer = server.beSilent();
  for (let i = 0; i < 5; i += 1) {
    server.source.refresh();
    server.seconds += 30;
  }
  answer();
  await turn();
  assert.equal(server.loads, 1);
});

test("unknown keys do not flood the server", async () => {
  const server = new Server(published(["a"]));
  await server.kids();
  // 1000 invented keys in 100 seconds. The server first works, then fails.
  for (let i = 0; i < 1000; i += 1) {
    if (i === 500) server.text = undefined;
    assert.equal(await server.kids(), "a");
    server.source.refresh();
    server.seconds = i / 10;
  }
  assert.equal(server.loads, 4);
});

test("the pause after failures grows", async () => {
  const server = new Server();
  await assert.rejects(server.source.current(), KeysUnavailable);
  let loads = 1;
  for (const pause of [1, 2, 4, 8, 16, 30, 30]) {
    for (let i = 0; i < pause * 8; i += 1) {
      await assert.rejects(server.source.current(), KeysUnavailable);
      assert.equal(server.loads, loads);
      server.seconds += 0.125;
    }
    server.seconds += pause * 0.2;
    await assert.rejects(server.source.current(), KeysUnavailable);
    loads += 1;
    assert.equal(server.loads, loads);
  }

  // A good load ends the row: the next failure starts again with one second.
  server.text = published(["a"]);
  server.seconds += 36;
  await server.kids();
  server.text = undefined;
  server.seconds += 300;
  await server.kids();
  server.seconds += 1.2;
  await server.kids();
  assert.equal(server.loads, loads + 3);
});

test("the pause is random and never shorter", () => {
  for (const [failures, least] of [
    [1, 1],
    [2, 2],
    [3, 4],
    [4, 8],
    [5, 16],
    [6, 30],
    [7, 30],
    [2000, 30],
  ] as const) {
    const pauses = new Set(Array.from({ length: 100 }, () => pauseAfter(failures) / 1000));
    assert.ok(Math.min(...pauses) >= least && Math.max(...pauses) <= least * 1.2, `${failures}`);
    assert.ok(pauses.size > 50, `${failures}`);
  }
});

test("the server is down", async () => {
  const server = new Server(published(["a"]));
  await server.kids();
  server.text = undefined;
  for (server.seconds = 300; server.seconds < 3600; server.seconds += 1) {
    assert.equal(await server.kids(), "a");
  }
  await assert.rejects(server.source.current(), KeysUnavailable);

  server.text = published(["a"]);
  server.seconds += 36;
  assert.equal(await server.kids(), "a");
});

test("no keys yet", async () => {
  let loads = 0;
  const down = createServer((_, response) => {
    loads += 1;
    response.writeHead(503).end();
  });
  const verifier = new Verifier({ ...SETTINGS, jwks_uri: await listen(down) });
  for (let i = 0; i < 20; i += 1) {
    // Without keys nothing is said about the token, not even that it is no token.
    await assert.rejects(verifier.verify("junk"), KeysUnavailable);
  }
  assert.equal(loads, 1);
  stop(down);
});

test("a bad or older set does not replace the keys", async () => {
  for (const following of [
    "<html>",
    '{"keys":[]}',
    published(["b"], 6),
    published(["b"]),
    published(["b"], 7),
    published(["a", "b"], 7),
  ]) {
    const server = new Server(published(["a"], 7));
    await server.kids();
    server.text = following;
    server.seconds = 300;
    await server.kids();
    assert.equal(await server.kids(), "a", following);
    server.text = published(["b"], 8);
    server.seconds += 30;
    await server.kids();
    assert.equal(await server.kids(), "b", following);
  }
});

let redirectTargetHits = 0;

const web = createServer((request, response) => {
  switch (request.url) {
    case "/secret-target":
      redirectTargetHits += 1;
      response.end(JWKS);
      break;
    case "/keys":
      response.end(JWKS);
      break;
    case "/r301":
      response.writeHead(301, { location: "/secret-target" }).end();
      break;
    case "/moved":
      response.writeHead(302, { location: "/secret-target" }).end();
      break;
    case "/r303":
      response.writeHead(303, { location: "/secret-target" }).end();
      break;
    case "/r307":
      response.writeHead(307, { location: "/secret-target" }).end();
      break;
    case "/r308":
      response.writeHead(308, { location: "/secret-target" }).end();
      break;
    case "/e500":
      response.writeHead(500).end("internal server error");
      break;
    case "/broken":
      response.writeHead(502).end("bad gateway");
      break;
    case "/e503":
      response.writeHead(503).end("service unavailable");
      break;
    case "/giant-cl": {
      const body = Buffer.alloc(2 * 1024 * 1024, 0x20);
      response.writeHead(200, { "content-length": String(body.length) });
      response.end(body);
      break;
    }
    case "/giant-chunk": {
      response.writeHead(200, { "transfer-encoding": "chunked" });
      response.end(Buffer.alloc(1024 * 1024, 0x20));
      break;
    }
    case "/endless": {
      const write = () => {
        while (!response.destroyed && response.write(Buffer.alloc(65536)));
      };
      response.on("drain", write);
      write();
      break;
    }
    case "/drops": {
      const timer = setInterval(() => response.write(" "), 50);
      response.on("close", () => clearInterval(timer));
      break;
    }
    case "/stall-after-byte": {
      const timer = setTimeout(() => response.write("{"), 150);
      response.on("close", () => clearTimeout(timer));
      break;
    }
    default: // Silent.
  }
});
let address = "";
before(async () => {
  address = await listen(web);
});
after(() => stop(web));

async function listen(server: HttpServer): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `http://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

async function listenHttps(server: HttpsServer): Promise<string> {
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  return `https://127.0.0.1:${(server.address() as AddressInfo).port}`;
}

function stop(server: HttpServer | HttpsServer): void {
  server.close();
  server.closeAllConnections();
}

test("fetch", async () => {
  redirectTargetHits = 0;
  assert.equal(new TextDecoder().decode(await fetchFrom(`${address}/keys`)), JWKS);
  assert.equal((await fetchFrom(`${address}/endless`)).length, MAX_KEY_SET_BYTES + 1);
  assert.equal((await fetchFrom(`${address}/giant-chunk`)).length, MAX_KEY_SET_BYTES + 1);
  for (const path of [
    "/r301",
    "/moved",
    "/r303",
    "/r307",
    "/r308",
    "/e500",
    "/broken",
    "/e503",
    "/giant-cl",
    "/silent",
    "/drops",
    "/stall-after-byte",
  ]) {
    const start = performance.now();
    await assert.rejects(fetchFrom(address + path, 300), path);
    assert.ok(performance.now() - start < 1500, path);
  }
  assert.equal(redirectTargetHits, 0);
});

test("HTTPS JWKS enforces TLS 1.3, supports tls_ca_pem and AUTH_CA_CERT, and refuses TLS 1.2", async () => {
  const pki = makeTestPki();
  const byName = new Map(TOKENS.tokens.map((entry) => [entry.name, entry.token]));
  const edToken = byName.get("person") ?? "";
  const ml44Token = byName.get("person_mldsa44") ?? "";
  const ml65Token = byName.get("person_mldsa65") ?? "";

  // 1. TLS 1.3 server delivering mixed Ed25519 + ML-DSA-44 + ML-DSA-65 JWKS.
  const tls13Server = createHttpsServer(
    { key: pki.keyPem, cert: pki.certPem, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" },
    (_, response) => {
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JWKS);
    },
  );
  const tls13Url = `${await listenHttps(tls13Server)}/jwks.json`;

  // 2. TLS 1.2-only server using the exact same trusted CA: must be rejected!
  let tls12Hits = 0;
  const tls12Server = createHttpsServer(
    { key: pki.keyPem, cert: pki.certPem, minVersion: "TLSv1.2", maxVersion: "TLSv1.2" },
    (_, response) => {
      tls12Hits += 1;
      response.writeHead(200, { "content-type": "application/json" });
      response.end(JWKS);
    },
  );
  const tls12Url = `${await listenHttps(tls12Server)}/jwks.json`;

  const tempDir = mkdtempSync(join(tmpdir(), "oxi-auth-verify-ca-"));
  const caPath = join(tempDir, "ca.pem");
  writeFileSync(caPath, pki.caPem, "utf8");
  const prevCaEnv = env.AUTH_CA_CERT;

  try {
    delete env.AUTH_CA_CERT;

    // Without custom CA, untrusted self-signed TLS 1.3 server must be rejected.
    await assert.rejects(fetchFrom(tls13Url, 2000));

    // With explicit tls_ca_pem, TLS 1.3 succeeds and verifies Ed25519 + ML-DSA-44 + ML-DSA-65.
    const verifier = new Verifier({ ...SETTINGS, jwks_uri: tls13Url, tls_ca_pem: pki.caPem });
    assert.equal((await at(TOKENS.now, () => verifier.verify(edToken))).kid, "access-1");
    assert.equal((await at(TOKENS.now, () => verifier.verify(ml44Token))).kid, "mldsa44-1");
    assert.equal((await at(TOKENS.now, () => verifier.verify(ml65Token))).kid, "mldsa65-1");

    // With AUTH_CA_CERT pointing to a PEM file path, TLS 1.3 succeeds without tls_ca_pem.
    env.AUTH_CA_CERT = caPath;
    const fileCaVerifier = new Verifier({ ...SETTINGS, jwks_uri: tls13Url });
    assert.equal((await at(TOKENS.now, () => fileCaVerifier.verify(ml65Token))).kid, "mldsa65-1");

    // With AUTH_CA_CERT containing inline PEM, TLS 1.3 also succeeds.
    env.AUTH_CA_CERT = pki.caPem;
    const inlineCaVerifier = new Verifier({ ...SETTINGS, jwks_uri: tls13Url });
    assert.equal((await at(TOKENS.now, () => inlineCaVerifier.verify(edToken))).kid, "access-1");

    // TLS 1.2-only server MUST be rejected even when its CA is trusted!
    await assert.rejects(fetchFrom(tls12Url, 2000, pki.caPem));
    const tls12Verifier = new Verifier({ ...SETTINGS, jwks_uri: tls12Url, tls_ca_pem: pki.caPem });
    await assert.rejects(
      at(TOKENS.now, () => tls12Verifier.verify(edToken)),
      KeysUnavailable,
    );
    assert.equal(tls12Hits, 0, "HTTP request must never reach a TLS 1.2-only server");
  } finally {
    if (prevCaEnv === undefined) delete env.AUTH_CA_CERT;
    else env.AUTH_CA_CERT = prevCaEnv;
    rmSync(tempDir, { recursive: true, force: true });
    stop(tls13Server);
    stop(tls12Server);
  }
});

test("HTTPS ClientHello advertises only TLS 1.3 and prefers X25519MLKEM768", async () => {
  const { promise: helloPromise, resolve: onHello } = Promise.withResolvers<Buffer>();
  const capture = createTcpServer((socket) => {
    const chunks: Buffer[] = [];
    socket.on("data", (chunk: Buffer) => {
      chunks.push(chunk);
      const buf = Buffer.concat(chunks);
      if (buf.length >= 5) {
        const target = 5 + buf.readUInt16BE(3);
        if (buf.length >= target) {
          onHello(buf.subarray(0, target));
          socket.destroy();
        }
      }
    });
  });
  await new Promise<void>((resolve) => capture.listen(0, "127.0.0.1", resolve));
  const port = (capture.address() as AddressInfo).port;
  try {
    const req = fetchFrom(`https://127.0.0.1:${port}/jwks.json`, 2000).catch(() => {});
    const record = await helloPromise;
    await req;

    assert.equal(record[0], 0x16, "TLS handshake record");
    assert.equal(record[5], 0x01, "ClientHello message");
    let pos = 9 + 2 + 32;
    pos += 1 + (record[pos] ?? 0);
    pos += 2 + record.readUInt16BE(pos);
    pos += 1 + (record[pos] ?? 0);
    const extEnd = pos + 2 + record.readUInt16BE(pos);
    pos += 2;

    const versions: number[] = [];
    const groups: number[] = [];
    while (pos + 4 <= extEnd) {
      const extType = record.readUInt16BE(pos);
      const extLen = record.readUInt16BE(pos + 2);
      const data = record.subarray(pos + 4, pos + 4 + extLen);
      pos += 4 + extLen;
      if (extType === 0x002b) {
        const listLen = data[0] ?? 0;
        for (let i = 1; i <= listLen; i += 2) versions.push(data.readUInt16BE(i));
      } else if (extType === 0x000a) {
        const listLen = data.readUInt16BE(0);
        for (let i = 2; i < 2 + listLen; i += 2) groups.push(data.readUInt16BE(i));
      }
    }
    assert.deepEqual(versions, [0x0304], "client must advertise ONLY TLS 1.3");
    assert.equal(groups[0], 0x11ec, "X25519MLKEM768 (0x11ec) must be preferred");
  } finally {
    capture.close();
  }
});

test("a token with an unknown key starts a load", async () => {
  let loads = 0;
  const keys = createServer((_, response) => {
    loads += 1;
    response.end(published(["a"]));
  });
  const verifier = new Verifier({ ...SETTINGS, jwks_uri: await listen(keys) });
  const token = TOKENS.tokens[0]?.token ?? "";
  const { now } = performance;
  assert.equal(await reasonOf(verifier.verify(token)), "key_unknown");
  performance.now = () => now.call(performance) + 31_000;
  assert.equal(await reasonOf(verifier.verify(token)), "key_unknown");
  performance.now = now;
  await sleep(300);
  assert.equal(loads, 2);
  stop(keys);
});

test("verify with keys from the network", async () => {
  const verifier = new Verifier({ ...SETTINGS, jwks_uri: `${address}/keys` });
  const cases = TOKENS.tokens.filter(({ policy }) => policy === "default");
  const reasons = await at(TOKENS.now, () =>
    Promise.all(cases.map(({ token }) => reasonOf(verifier.verify(token)))),
  );
  assert.deepEqual(
    reasons,
    cases.map(({ reason }) => reason),
  );
});

test("key rotation overlap verifies real tokens", async () => {
  const x1 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";
  const x2 = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E";
  const jwksOf = (generation: number, pairs: ReadonlyArray<readonly [string, string]>) =>
    JSON.stringify({
      generation,
      keys: pairs.map(([kid, x]) => ({ kty: "OKP", crv: "Ed25519", kid, x })),
    });
  const byName = new Map(TOKENS.tokens.map((entry) => [entry.name, entry.token]));
  const v1Token = byName.get("person") ?? "";
  const v2Token = byName.get("second_key") ?? "";

  let currentJwks = jwksOf(1, [["access-1", x1]]);
  const rotServer = createServer((_, response) => {
    response.end(currentJwks);
  });
  const url = await listen(rotServer);
  const { now } = performance;
  let offsetMs = 0;
  performance.now = () => now.call(performance) + offsetMs;
  try {
    const verifier = new Verifier({
      ...SETTINGS,
      jwks_uri: url,
      jwks_refresh_interval_secs: 300,
      unknown_kid_refresh_cooldown_secs: 30,
    });

    // Phase 1: only access-1 is published.
    assert.equal((await at(TOKENS.now, () => verifier.verify(v1Token))).kid, "access-1");
    assert.equal(await reasonOf(at(TOKENS.now, () => verifier.verify(v2Token))), "key_unknown");

    // Phase 2: overlap publishes both access-1 and access-2.
    currentJwks = jwksOf(2, [
      ["access-1", x1],
      ["access-2", x2],
    ]);
    offsetMs += 31_000;
    assert.equal(await reasonOf(at(TOKENS.now, () => verifier.verify(v2Token))), "key_unknown");
    await sleep(300);
    assert.equal((await at(TOKENS.now, () => verifier.verify(v1Token))).kid, "access-1");
    assert.equal((await at(TOKENS.now, () => verifier.verify(v2Token))).kid, "access-2");

    // Phase 3: cutover retires access-1, keeping only access-2.
    currentJwks = jwksOf(3, [["access-2", x2]]);
    offsetMs += 300_000;
    assert.equal((await at(TOKENS.now, () => verifier.verify(v2Token))).kid, "access-2");
    await sleep(300);
    assert.equal((await at(TOKENS.now, () => verifier.verify(v2Token))).kid, "access-2");
    assert.equal(await reasonOf(at(TOKENS.now, () => verifier.verify(v1Token))), "key_unknown");
  } finally {
    performance.now = now;
    stop(rotServer);
  }
});

test("concurrent unknown kids coalesce to one refresh and respect backoff", async () => {
  const byName = new Map(TOKENS.tokens.map((entry) => [entry.name, entry.token]));
  const v2Token = byName.get("second_key") ?? "";
  let loads = 0;
  const herdServer = createServer((_, response) => {
    loads += 1;
    response.end(published(["access-1"]));
  });
  const url = await listen(herdServer);
  const { now } = performance;
  let offsetMs = 0;
  performance.now = () => now.call(performance) + offsetMs;
  try {
    const verifier = new Verifier({
      ...SETTINGS,
      jwks_uri: url,
      unknown_kid_refresh_cooldown_secs: 30,
    });
    assert.equal(await reasonOf(at(TOKENS.now, () => verifier.verify(v2Token))), "key_unknown");
    assert.equal(loads, 1);

    offsetMs += 31_000;
    const reasons = await Promise.all(
      Array.from({ length: 100 }, () => reasonOf(at(TOKENS.now, () => verifier.verify(v2Token)))),
    );
    assert.ok(reasons.every((reason) => reason === "key_unknown"));
    await sleep(200);
    assert.equal(loads, 2);

    // Failure backoff longer than cooldown must not be bypassed by an unknown kid refresh.
    let backoffSeconds = 0;
    let backoffLoads = 0;
    const backoffSource = new KeySource(
      async () => {
        backoffLoads += 1;
        if (backoffLoads === 1) return new TextEncoder().encode(published(["access-1"]));
        throw new Error("down");
      },
      { refreshMs: 1_000, hardTtlMs: 3_600_000, cooldownMs: 1_000 },
      () => backoffSeconds * 1000,
    );
    await backoffSource.current();
    assert.equal(backoffLoads, 1);
    for (const step of [2, 3, 5, 10, 20, 38]) {
      backoffSeconds += step;
      await backoffSource.current();
      await turn();
    }
    const loadsAtPeak = backoffLoads;
    assert.equal(loadsAtPeak, 7);
    // Cooldown (1s) has passed, but peak failure backoff (>=30s) has not: refresh must wait.
    backoffSeconds += 10;
    backoffSource.refresh();
    await turn();
    assert.equal(backoffLoads, loadsAtPeak);
  } finally {
    performance.now = now;
    stop(herdServer);
  }
});

test("malformed JWKs and foreign algorithms do not break valid keys or panic", async () => {
  const x1 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";
  const byName = new Map(TOKENS.tokens.map((entry) => [entry.name, entry.token]));
  const v1Token = byName.get("person") ?? "";
  const mixed = JSON.stringify({
    generation: 1,
    keys: [
      { kty: "RSA", kid: "rsa-1", n: "AQAB", e: "AQAB" },
      { kty: "EC", crv: "P-256", kid: "access-1", x: "AA", y: "AA" },
      { kty: "OKP", crv: "Ed448", kid: "ed448-1", x: x1 },
      { kty: "OKP", crv: "Ed25519", use: "enc", kid: "enc-1", x: x1 },
      {
        kty: "OKP",
        crv: "Ed25519",
        alg: "EdDSA",
        use: "sig",
        key_ops: ["verify"],
        kid: "access-1",
        x: x1,
      },
    ],
  });
  let current = mixed;
  const server = createServer((_, response) => response.end(current));
  const url = await listen(server);
  const { now } = performance;
  let offsetMs = 0;
  performance.now = () => now.call(performance) + offsetMs;
  try {
    const verifier = new Verifier({ ...SETTINGS, jwks_uri: url });
    assert.equal((await at(TOKENS.now, () => verifier.verify(v1Token))).kid, "access-1");

    const brokenCases = [
      JSON.stringify({
        generation: 2,
        keys: [{ kty: "OKP", crv: "Ed25519", kid: "access-1", x: "!!!not-base64url!!!" }],
      }),
      JSON.stringify({
        generation: 2,
        keys: [{ kty: "OKP", crv: "Ed25519", kid: "access-1", x: "AAAA" }],
      }),
      JSON.stringify({
        generation: 2,
        keys: [{ kty: "OKP", crv: "Ed25519", kid: "access-1", x: `${x1}A` }],
      }),
      JSON.stringify({
        generation: 2,
        keys: [
          { kty: "OKP", crv: "Ed25519", kid: "access-1", x: x1 },
          { kty: "OKP", crv: "Ed25519", kid: "bad-2", x: "short" },
        ],
      }),
      '{"keys":[truncated',
    ];
    for (const broken of brokenCases) {
      current = broken;
      offsetMs += 300_000;
      assert.equal((await at(TOKENS.now, () => verifier.verify(v1Token))).kid, "access-1");
      await sleep(150);
      assert.equal((await at(TOKENS.now, () => verifier.verify(v1Token))).kid, "access-1");
    }
  } finally {
    performance.now = now;
    stop(server);
  }
});
