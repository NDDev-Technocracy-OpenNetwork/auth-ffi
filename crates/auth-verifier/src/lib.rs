//! Says who is calling: checks access tokens and keeps the issuer's public keys fresh.
//!
//! A service needs nothing else: no database, no cache server, no code of the auth server. The
//! rules, for tokens and for loading keys, are in the
//! [access token contract](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/blob/main/docs/access-token.md).
//!
//! Tokens are signed with Ed25519 (`EdDSA` / `Ed25519`) or post-quantum `ML-DSA-44` / `ML-DSA-65`
//! (RFC 9964) and verified with AWS-LC. Key sets are downloaded over strict TLS 1.3 with hybrid
//! post-quantum key exchange (`X25519MLKEM768`).
//!
//! ```no_run
//! use nddev_auth_verifier::{AccessPolicy, PrincipalKind, TokenVerifier, VerifyError};
//!
//! # async fn example(token: &str) -> Result<(), Box<dyn std::error::Error>> {
//! let policy = AccessPolicy::new(
//!     "https://issuer.example",
//!     "https://api.example",
//!     &[PrincipalKind::Interactive],
//! )?;
//! let verifier = TokenVerifier::new("https://issuer.example/.well-known/jwks.json", policy)?;
//! match verifier.verify_bearer(token).await {
//!     Ok(caller) => println!("{}", caller.sub),
//!     Err(VerifyError::KeysUnavailable(_)) => println!("503, try again later"),
//!     Err(_) => println!("401 invalid_token"),
//! }
//! # Ok(())
//! # }
//! ```
//!
//! With the feature `axum` a handler takes [`LocalJwksPrincipal`], and the verifier is the state
//! of the router or a part of it via `axum::extract::FromRef` (including inside an `Arc`):
#![cfg_attr(
    feature = "axum",
    doc = r#"
```no_run
use std::sync::Arc;

use axum::Router;
use axum::extract::FromRef;
use axum::routing::get;
use nddev_auth_verifier::{AccessPolicy, LocalJwksPrincipal, PrincipalKind, TokenVerifier};

struct AppState {
    tokens: TokenVerifier,
}

impl FromRef<AppState> for TokenVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.tokens.clone()
    }
}

async fn whoami(LocalJwksPrincipal { claims }: LocalJwksPrincipal) -> String {
    format!("{} in {}", claims.sub, claims.tenant_id)
}

# fn example() -> Result<Router, Box<dyn std::error::Error>> {
let policy = AccessPolicy::new(
    "https://issuer.example",
    "https://api.example",
    &[PrincipalKind::Interactive, PrincipalKind::Service],
)?;
let tokens = TokenVerifier::new("https://issuer.example/.well-known/jwks.json", policy)?;
let state = Arc::new(AppState { tokens });
Ok(Router::new().route("/whoami", get(whoami)).with_state(state))
# }
```
"#
)]
#![forbid(unsafe_code)]

#[cfg(feature = "axum")]
mod extractor;
mod fetch;
mod source;
mod verifier;

pub use nddev_auth_verifier_core::{
    AccessPolicy, AccessToken, Algorithm, InvalidPolicy, KeySet, PrincipalKind, PublicKey, Reason,
    Refused,
};

#[cfg(feature = "axum")]
pub use extractor::{LocalJwksPrincipal, TokenRejection, bearer_token};
pub use fetch::SetupError;
pub use source::KeysUnavailable;
pub use verifier::{TokenVerifier, VerifyError};
