# oxi-auth-verify

Part of the **oxi** open-source family ([oxi-auth](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth) and [oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify)).

Checks Ed25519 (`EdDSA`) and post-quantum `ML-DSA-44` / `ML-DSA-65` (RFC 9964) access tokens and keeps public keys fresh over strict TLS 1.3 with hybrid post-quantum key exchange (`X25519MLKEM768`).

```rust
use oxi_auth_verify::{AccessPolicy, PrincipalKind, TokenVerifier, VerifyError};

let policy = AccessPolicy::new(
    "https://issuer.example",
    "https://api.example",
    &[PrincipalKind::Interactive],
)?;
let verifier = TokenVerifier::new("https://issuer.example/.well-known/jwks.json", policy)?;
match verifier.verify_bearer(token).await {
    Ok(caller) => { /* caller.sub, caller.tenant_id, ... */ }
    Err(VerifyError::KeysUnavailable(_)) => { /* HTTP 503 */ }
    Err(_) => { /* HTTP 401 invalid_token */ }
}
```

- `#![forbid(unsafe_code)]`, zero OpenSSL (pure Rust + AWS-LC).
- Rejects DPoP-bound tokens (`cnf.jkt`) in `verify_bearer` and the optional `axum` feature's `LocalJwksPrincipal` extractor.
- See the [access token contract](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md) and the [Rust integration guide](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/connect-rust.md).
