# Rust Example Service

Minimal Axum HTTP service using [`nddev-auth-verifier`](../../crates/auth-verifier) with local Ed25519 / ML-DSA-44 / ML-DSA-65 verification, automatic background JWKS refresh over strict TLS 1.3 (`X25519MLKEM768`), DPoP `cnf.jkt` rejection on Bearer endpoints, and optional live revocation check via `AUTH_ME_URL`.

## Environment Variables

| Variable | Required | Description |
| --- | --- | --- |
| `PORT` | No | TCP port to listen on (default `8080`). |
| `AUTH_ISSUER` | Yes | Exact expected `iss` claim. |
| `AUTH_AUDIENCE` | Yes | Exact expected `aud` claim. |
| `AUTH_JWKS_URL` | Yes | Access-token JWKS URL (`https://...`, or `http://` on loopback). |
| `AUTH_CA_CERT` | No | Path to a PEM root CA bundle (or inline PEM) for private/test CAs. |
| `AUTH_ME_URL` | No | Auth-server endpoint queried with the caller's Bearer token to detect revocation. |

## Endpoints

- `GET /healthz` -> `200 OK` with body `ok`.
- `GET /protected` -> `200 OK` JSON `{"sub","tenant_id","place_id","principal_kind"}` on a valid Bearer access token, `401 Unauthorized` JSON `{"error": ...}` on invalid, revoked, or DPoP-bound tokens, or `503 Service Unavailable` when keys or `AUTH_ME_URL` cannot be reached.

## Running & Testing

```sh
AUTH_ISSUER="https://issuer.example" \
AUTH_AUDIENCE="https://api.example" \
AUTH_JWKS_URL="https://issuer.example/.well-known/jwks.json" \
cargo run --manifest-path examples/rust/Cargo.toml
```

```sh
cargo test --manifest-path examples/rust/Cargo.toml
```
