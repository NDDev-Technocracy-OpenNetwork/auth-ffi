# Connecting a Rust Service

Use `oxi-auth-verify` to verify access tokens in a Rust service without a database, cache server, or auth-server SDK. It checks the whole [access token contract](access-token.md) — `EdDSA`/`Ed25519`, post-quantum `ML-DSA-44` and `ML-DSA-65` (RFC 9964) from a mixed JWKS, and `cnf.jkt` DPoP binding — and downloads public keys over strict TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`) backed by AWS-LC (no OpenSSL).

If you only want offline verification with your own key transport and zero network dependencies, use `oxi-auth-verify-core` directly.

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## Installation

Use a current stable Rust toolchain (edition 2024, minimum declared version 1.85), a C compiler, CMake and pkg-config. Use the Git tag for dependencies. Neither crate is published on crates.io.

For a new Axum project, run `cargo new --bin protected-service`, then add the following entries under `[dependencies]` in `protected-service/Cargo.toml`.

```toml
[dependencies]
axum = "0.8"
serde_json = "1"
tokio = { version = "1", features = ["macros", "rt-multi-thread", "net"] }
oxi-auth-verify = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify", tag = "v0.4.0", features = ["axum"] }
```

Without Axum (any async runtime on Tokio):

```toml
[dependencies]
oxi-auth-verify = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify", tag = "v0.4.0" }
```

For the [offline verifier](../crates/auth-verifier-core/README.md), add only the core crate.

```toml
[dependencies]
oxi-auth-verify-core = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify", tag = "v0.4.0" }
```

### Upgrading the offline verifier from 0.3.0

Keep the dependency name `nddev-auth-verifier-core` and use the Git URL and
`v0.4.0` tag shown above. Existing `nddev_auth_verifier_core` imports still work.
The deprecated crate re-exports the entire public API of `oxi-auth-verify-core`.
With both crates from the same source and version, keys, policies, tokens and
errors pass between them without conversion.

Before the planned removal in `1.0.0`, rename the dependency to
`oxi-auth-verify-core` and replace `nddev_auth_verifier_core` with
`oxi_auth_verify_core` in imports.

## `TokenVerifier`

Build one `AccessPolicy` and one `TokenVerifier` at startup. Clones of `TokenVerifier` share the same cached key set and background loader.

```rust
use oxi_auth_verify::{AccessPolicy, PrincipalKind, TokenVerifier, VerifyError};

let policy = AccessPolicy::new(
    "https://issuer.example",
    "https://api.example",
    &[PrincipalKind::Interactive, PrincipalKind::Service],
)?;

// Default webpki root CAs, strict TLS 1.3 + X25519MLKEM768.
let verifier = TokenVerifier::new("https://issuer.example/.well-known/jwks.json", policy)?;
```

- Always give the verifier the JWKS URL for **access tokens**, never the JWKS URL for ID tokens.
- Plain `http://` is only accepted for loopback addresses (`localhost`, `127.0.0.1`, `[::1]`). Every remote address must use `https://` with TLS 1.3; TLS 1.2 servers are refused.
- For private or staging CAs, pass a PEM bundle with `TokenVerifier::with_ca_pem(url, policy, pem_bytes)` or a PEM file path with `TokenVerifier::with_ca_file(url, policy, path)`.
- For unit tests or offline verification without a network, use `TokenVerifier::with_key_set(policy, key_set)` or `TokenVerifier::with_key_finder(policy, finder)` (optionally with `.with_clock(...)`).

### `verify_bearer` vs `verify` (DPoP `cnf_jkt` protection)

Access tokens in contract version 3 may carry a DPoP confirmation claim (`cnf.jkt`, RFC 9449):

- **`verifier.verify_bearer(token).await`** — use this for every `Authorization: Bearer` endpoint. It runs the full contract check and refuses any token with `claims.cnf_jkt.is_some()` (`VerifyError::DpopBound`), preventing a stolen DPoP-bound token from being replayed as a plain Bearer credential.
- **`verifier.verify(token).await`** — use this only when your handler implements DPoP proof verification (`Authorization: DPoP` + `DPoP` header) and compares the proof key's JWK thumbprint against `claims.cnf_jkt`.

Handle the error variants carefully:

```rust
match verifier.verify_bearer(token).await {
    Ok(caller) => {
        // caller.sub, caller.tenant_id, caller.place_id, caller.principal_kind, caller.scopes
    }
    Err(VerifyError::KeysUnavailable(_)) => {
        // Answer with HTTP 503 Service Unavailable, NOT 401.
    }
    Err(VerifyError::Refused(refused)) => {
        // Log `refused.reason()` internally; answer the client only with HTTP 401 `invalid_token`.
    }
    Err(VerifyError::DpopBound) => {
        // DPoP-bound token submitted as Bearer; answer with HTTP 401 `invalid_token`.
    }
    Err(_) => {
        // Answer with HTTP 401 `invalid_token`.
    }
}
```

Never expose the refusal reason to the caller.

## Axum Extractor (`LocalJwksPrincipal`)

With `features = ["axum"]`, handlers take `LocalJwksPrincipal` directly. The extractor:

1. Parses a single `Authorization: Bearer <token>` header via `bearer_token` (duplicate headers and empty values fail immediately with 401 without touching the key loader).
2. Calls `TokenVerifier::verify_bearer`, automatically rejecting DPoP-bound tokens (`cnf_jkt.is_some()`).
3. Maps missing/invalid/DPoP-bound tokens to HTTP `401 Unauthorized` JSON (`{"error": ..., "message": ...}`) and missing/expired JWKS to HTTP `503 Service Unavailable` (`{"error": "keys_unavailable", ...}`).

For a runnable service, put the following code in `src/main.rs`. The router shares one verifier across all requests.

```rust
use std::sync::Arc;

use axum::extract::FromRef;
use axum::routing::get;
use axum::{Json, Router};
use oxi_auth_verify::{AccessPolicy, LocalJwksPrincipal, PrincipalKind, TokenVerifier};

struct AppState {
    tokens: TokenVerifier,
}

impl FromRef<AppState> for TokenVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.tokens.clone()
    }
}

async fn protected(LocalJwksPrincipal { claims }: LocalJwksPrincipal) -> Json<serde_json::Value> {
    Json(serde_json::json!({
        "sub": claims.sub,
        "tenant_id": claims.tenant_id,
        "place_id": claims.place_id,
        "principal_kind": claims.principal_kind,
    }))
}

fn router(verifier: TokenVerifier) -> Router {
    let state = Arc::new(AppState { tokens: verifier });
    Router::new()
        .route("/protected", get(protected))
        .with_state(state)
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let issuer = std::env::var("AUTH_ISSUER")?;
    let audience = std::env::var("AUTH_AUDIENCE")?;
    let policy = AccessPolicy::new(
        &issuer,
        &audience,
        &[PrincipalKind::Interactive, PrincipalKind::Service],
    )?;
    let verifier = TokenVerifier::new(&std::env::var("AUTH_JWKS_URL")?, policy)?;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:8080").await?;
    axum::serve(listener, router(verifier)).await?;
    Ok(())
}
```

Set `AUTH_ISSUER`, `AUTH_AUDIENCE` and `AUTH_JWKS_URL` as described below. Run `cargo run` from the project directory. The service listens at `http://127.0.0.1:8080/protected`. A request without an Authorization header returns 401.

For tests against the bundled vectors, use `verifier.with_clock(move || now)` with the `i64` timestamp from `tokens.json`. Keep the real clock in a running service.

## Example Service

The following service and test commands use the full source checkout. Run them from the repository root after setting your issuer, audience and endpoint URLs. For private CAs, set `AUTH_CA_CERT` to a trusted PEM file.

```sh
git clone --depth 1 --branch v0.4.0 https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify.git
cd oxi-auth-verify
```

[`examples/rust/`](../examples/rust) is a complete, minimal Axum service implementing the standard 6-environment-variable contract:

| Variable | Required | Meaning |
| --- | --- | --- |
| `PORT` | No | TCP port to bind (default `8080`). |
| `AUTH_ISSUER` | Yes | Exact `iss` claim. |
| `AUTH_AUDIENCE` | Yes | Exact `aud` claim. |
| `AUTH_JWKS_URL` | Yes | Access-token JWKS URL. |
| `AUTH_CA_CERT` | No | PEM file path or inline PEM root CA for private/test CAs. |
| `AUTH_ME_URL` | No | Optional auth-server `/me` URL checked on `/protected` for live revocation. |

Endpoints:

- `GET /healthz` -> `200 OK` (`ok`)
- `GET /protected` -> `200 OK` JSON `{sub, tenant_id, place_id, principal_kind}` or `401 Unauthorized` JSON `{error}`

Run it locally:

```sh
PORT=8080 \
AUTH_ISSUER="https://issuer.example" \
AUTH_AUDIENCE="https://api.example" \
AUTH_JWKS_URL="https://issuer.example/.well-known/jwks.json" \
cargo run --manifest-path examples/rust/Cargo.toml
```

## Key Rotation Without Restart

`TokenVerifier` handles key rotation and algorithm migration (`EdDSA` -> `ML-DSA-44` / `ML-DSA-65`) automatically with zero restarts:

- **Mixed JWKS:** Ed25519 (`OKP`) and ML-DSA (`AKP`) keys coexist in the same JWKS; unknown key types are skipped safely.
- **Proactive refresh:** Keys are refreshed in the background after 300 seconds while existing keys keep serving requests with zero network latency.
- **Unknown `kid` refresh:** If a token arrives signed by a newly published `kid`, the verifier refuses that token immediately (`key_unknown`) and triggers a coalesced background download (rate-limited to at most once per 30 seconds so invented `kid`s cannot flood the issuer). Subsequent requests verify against the new key.
- **Rollback protection (rule `S8`):** If the JWKS includes `generation`, an older or conflicting set is refused and the current valid cache stays active.
- **Outage tolerance:** Cached keys remain usable for up to 3600 seconds if the JWKS endpoint is temporarily unreachable, with exponential backoff (1s, 2s, 4s, 8s, 16s, 30s + up to 20% jitter). After 3600 seconds without a successful refresh, the verifier fails closed with `KeysUnavailable` (HTTP `503`).

## Revocation

Local JWT verification proves who issued the token and that it has not expired, but it cannot know that a user logged out, a session was revoked, or an account was locked a second ago.

- For low-risk reads, short access-token lifetimes plus local `LocalJwksPrincipal` verification are usually enough.
- For sensitive actions or immediate logout enforcement, verify the token locally first (so forged, expired, or DPoP-bound tokens never reach the auth server) and then query the auth server's `/me` (or introspection) endpoint with the verified Bearer token over strict TLS 1.3.
- Fail closed: treat `401`/`403` from the auth server as `401 invalid_token`, and treat `5xx` or network errors as `503` rather than bypassing revocation checks. See `MeClient` in [`examples/rust/src/main.rs`](../examples/rust/src/main.rs) for a complete implementation.
