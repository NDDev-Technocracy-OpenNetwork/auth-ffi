import assert from "node:assert/strict";
import { test } from "node:test";
import { type Settings, Verifier } from "../src/index.ts";
import { isAllowedAddress } from "../src/source.ts";
import { JWKS, SETTINGS } from "./support.ts";
import { makeTestPki } from "./tls_helper.ts";

const TENANT = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01";
const start = (settings: Record<string, unknown>) =>
  new Verifier({ ...SETTINGS, jwks: JWKS, ...settings } as Settings);

test("good settings", () => {
  start({});
  start({ required_tenant_id: TENANT, clock_skew_secs: 0 });
  const { caPem } = makeTestPki();
  new Verifier({
    ...SETTINGS,
    jwks_uri: "https://issuer.example.test/keys",
    tls_ca_pem: caPem,
  });
});

test("settings that are refused", () => {
  const { caPem } = makeTestPki();
  for (const changes of [
    { required_tenant: TENANT },
    { required_tenant_id: null },
    { required_tenant_id: undefined },
    { required_tenant_id: "" },
    { required_tenant_id: TENANT.toUpperCase() },
    { required_place_id: null },
    { required_place_id: undefined },
    { required_place_id: "main" },
    { issuer: "" },
    { issuer: undefined },
    { audience: "" },
    { allowed_principal_kinds: [] },
    { allowed_principal_kinds: null },
    { allowed_principal_kinds: ["person"] },
    { allowed_principal_kinds: ["guest"] },
    { allowed_principal_kinds: ["kiosk"] },
    { allowed_principal_kinds: ["interactive", "guest"] },
    { allowed_principal_kinds: "interactive" },
    { clock_skew_secs: -1 },
    { clock_skew_secs: 301 },
    { clock_skew_secs: 1.5 },
    { clock_skew_secs: "30" },
    { clock_skew_secs: undefined },
    { max_token_lifetime_secs: 0 },
    { max_token_lifetime_secs: 3601 },
    { jwks_hard_ttl_secs: 0 },
    { jwks_refresh_interval_secs: 3601 },
    { unknown_kid_refresh_cooldown_secs: 29 },
    { jwks_uri: "https://issuer.example.test/keys" },
    { tls_ca_pem: null },
    { tls_ca_pem: undefined },
    { tls_ca_pem: "" },
    { tls_ca_pem: "not a certificate" },
    { tls_ca_pem: "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n" },
    { tls_ca_pem: caPem.repeat(200) },
    { jwks: undefined },
    { jwks: "{}" },
  ]) {
    assert.throws(() => start(changes), TypeError, JSON.stringify(changes));
  }
  for (const name of ["issuer", "audience", "allowed_principal_kinds", "jwks"]) {
    const { [name]: _, ...rest } = { ...SETTINGS, jwks: JWKS } as Record<string, unknown>;
    assert.throws(() => new Verifier(rest as unknown as Settings), TypeError, name);
  }
});

test("the address of the keys", () => {
  for (const [address, allowed] of [
    ["https://auth.example.test/keys", true],
    ["http://127.0.0.1:8080/keys", true],
    ["http://localhost/keys", true],
    ["http://[::1]:8080/keys", true],
    ["http://auth.example.test/keys", false],
    ["http://localhost.example.test/keys", false],
    ["http://127.example.test/keys", false],
    ["https://user:pass@example.test/keys", false],
    ["https://auth.example.test/keys#part", false],
    ["file:///etc/keys", false],
    ["https://[", false],
    ["", false],
  ] as const) {
    assert.equal(isAllowedAddress(address), allowed, address);
  }
});
