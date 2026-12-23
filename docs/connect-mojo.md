# Connect a Mojo service

Verify access tokens in **Mojo 1.3** using `oxi_auth_verify.mojo` and the native C ABI shared library (`liboxi_auth_verify.so.1`). Keys are fetched over **TLS 1.3 only** with rustls and AWS-LC (`X25519MLKEM768`), with zero OpenSSL dependency and zero source checkout required.

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install Mojo and the release archive

Install Mojo 1.3.0 (the version tested in CI on Linux x86_64):

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install mojo-compiler==1.3.0
```

Download and unpack the release archive in one command (replace `VERSION` with the release tag you want; verify against `SHA256SUMS.txt` from the same [release](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases)):

```sh
VERSION=v0.4.0 && mkdir -p oxi-auth-verify && curl -fsSL "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/${VERSION}/oxi-auth-verify-${VERSION}-x86_64-unknown-linux-gnu.tar.gz" | tar -xz --strip-components=1 -C oxi-auth-verify
```

The extracted `oxi-auth-verify/` directory contains everything needed without cloning the repository or installing Rust:

- `oxi-auth-verify/mojo/oxi_auth_verify.mojo` — Mojo 1.3 binding module
- `oxi-auth-verify/lib/liboxi_auth_verify.so.1` — native verifier shared library
- `oxi-auth-verify/include/oxi_auth_verify.h` — C23 ABI header

## 2. Import `oxi_auth_verify` and open an HTTPS verifier

Pass `-I oxi-auth-verify/mojo` to `mojo run` or `mojo build` so your project imports `oxi_auth_verify` directly from the extracted archive:

```mojo
from std.os import getenv
from oxi_auth_verify import (
    AuthVerifier,
    OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN,
    OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE,
    OXI_AUTH_VERIFY_STATUS_OK,
)


def main() raises:
    var token = getenv("ACCESS_TOKEN", "")
    if token.byte_length() == 0:
        raise Error("Set ACCESS_TOKEN to a current access token")
    var kinds = List[String]()
    kinds.append("interactive")
    kinds.append("service")

    var verifier = AuthVerifier.open_https(
        lib_path="oxi-auth-verify/lib/liboxi_auth_verify.so.1",
        issuer="https://issuer.example",
        audience="https://api.example",
        jwks_uri="https://issuer.example/.well-known/jwks.json",
        allowed_principal_kinds=kinds,
        # Optional: set `ca_cert_path="/path/to/ca.pem"` (or inline `tls_ca_pem=...`)
        # when using a private or local test TLS 1.3 root CA.
    )

    var result = verifier.verify(token)
    if result.status == OXI_AUTH_VERIFY_STATUS_OK:
        # `result.claims_utf8` is schema_version 3 JSON (sub, tenant_id, place_id, principal_kind, ...).
        print(result.claims_utf8)
    elif result.status == OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE:
        # No usable keys yet (or hard TTL elapsed): return HTTP 503, not 401.
        print("503 keyset_unavailable")
    elif result.status == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN:
        # Log `result.reason` internally; NEVER return it to the caller.
        print("401 invalid_token (log reason:", result.reason, ")")

    _ = verifier.close()
```

Supply a current access token through `ACCESS_TOKEN` and replace the example issuer, audience and key URL. Key loading runs in the background. Reuse the same verifier across requests and return 503 until the first key set arrives. Section 3 includes a local test that supplies its own fresh tokens.

You can also open a verifier with a full custom policy JSON string via `AuthVerifier(lib_path, policy_json)` (see [`README.md`](../README.md#policy) for all policy settings).

## 3. Run the protected service example

[`examples/mojo/protected_service.mojo`](../examples/mojo/protected_service.mojo) is a minimal pure-Mojo HTTP service (zero Python runtime dependency; works with both `mojo run` and `mojo build`, and uses `curl` only when `AUTH_ME_URL` is set) that imports `oxi_auth_verify` from the staged archive directory and exposes:

- `GET /healthz` -> `200 OK`, body `ok`
- `GET /protected` (`Authorization: Bearer <token>`) ->
  - `200 OK`, `Content-Type: application/json`, body `{"sub":"...","tenant_id":"...","place_id":"...","principal_kind":"..."}`
  - `401 Unauthorized`, `Content-Type: application/json`, body `{"error":"..."}` on any missing, malformed, expired, foreign, or revoked token

### Environment variables

| Variable | Required | Meaning |
| --- | --- | --- |
| `PORT` | Yes | TCP port bound on `127.0.0.1:$PORT` |
| `AUTH_ISSUER` | Yes | Expected `iss` claim (exact string) |
| `AUTH_AUDIENCE` | Yes | Expected `aud` claim (exact string) |
| `AUTH_JWKS_URL` | Yes | HTTPS TLS 1.3 URL of the access-token JWKS |
| `AUTH_CA_CERT` | No | Path to a trusted root CA PEM file (used for both `AUTH_JWKS_URL` and `AUTH_ME_URL`) |
| `AUTH_ME_URL` | No | Optional `GET` endpoint checked with `Authorization: Bearer <token>` after local verification to enforce live session revocation |
| `OXI_AUTH_VERIFY_LIB` | No | Explicit path to `liboxi_auth_verify.so.1` (auto-detected from `./lib/`, `./dist/lib/`, or system library paths when unset) |

### Launch against an extracted release archive

```sh
PORT=8080 \
AUTH_ISSUER="https://issuer.example" \
AUTH_AUDIENCE="https://api.example" \
AUTH_JWKS_URL="https://issuer.example/.well-known/jwks.json" \
AUTH_CA_CERT="/path/to/ca.pem" \
AUTH_ME_URL="https://issuer.example/v1/auth/me" \
OXI_AUTH_VERIFY_LIB="$PWD/oxi-auth-verify/lib/liboxi_auth_verify.so.1" \
mojo run -I "$PWD/oxi-auth-verify/mojo" oxi-auth-verify/examples/mojo/protected_service.mojo
```

Check health and a protected call:

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS -H "Authorization: Bearer ${ACCESS_TOKEN}" http://127.0.0.1:8080/protected
```

Run the local TLS tests directly from the unpacked archive. They check key loading, refusals, rotation and revocation.

```sh
make -C oxi-auth-verify/examples/mojo DIST_DIR="$PWD/oxi-auth-verify" test
```

## 4. Key rotation without restarting

`liboxi_auth_verify` keeps the active JWKS in an immutable in-memory snapshot and refreshes it on a background thread over TLS 1.3:

- **Periodic refresh:** refreshes every `jwks_refresh_interval_secs` (default 300s) using `If-None-Match` / `ETag` (`304 Not Modified`) and enforces monotonic `generation` checks (`S8`).
- **Unknown `kid` refresh:** when a token arrives with a newly rotated `kid` (`reason == "key_unknown"`), `verify()` schedules a rate-limited background JWKS fetch (`unknown_kid_refresh_cooldown_secs`, default and minimum 30s).
- **Explicit coalesced refresh:** calling `verifier.refresh()` enqueues a non-blocking, coalesced background refresh without restarting the Mojo process. `examples/mojo/protected_service.mojo` uses a bounded unknown-`kid` refresh throttle and brief poll so the first request after a server key reload (`SIGHUP`) succeeds without dropping traffic.

During rotation, the issuer should publish the new public key in the JWKS before signing with it and keep the previous key published until tokens signed by it expire (see [Rules for the issuer](access-token.md#rules-for-the-issuer)).

## 5. Session revocation

Local JWT verification is intentionally stateless and offline (`verify()` never blocks on the network), so it cannot by itself observe a logout that happened seconds earlier.

To enforce immediate session revocation:

1. Verify the token locally first with `verifier.verify(token)` (fast cryptographic rejection of malformed, expired, or forged tokens before making any upstream request).
2. Set `AUTH_ME_URL` (for example `https://issuer.example/v1/auth/me`). For every locally valid token, the service sends `GET $AUTH_ME_URL` over TLS 1.3 (trusting `AUTH_CA_CERT` when set, with redirects disabled) forwarding `Authorization: Bearer <token>`.
3. Proceed only on HTTP `200`. If the auth server returns `401` or `403` (for example after `POST /v1/auth/logout`), fail closed and respond with `401 Unauthorized` (`{"error":"session_revoked"}`).
