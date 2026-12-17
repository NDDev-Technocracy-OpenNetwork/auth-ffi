//! Pure-Rust, zero-unsafe Ed25519 (`EdDSA`) `at+jwt` and JWKS verifier core.
//!
//! This crate enforces the strict `NDDev` v1 access-token profile:
//! - Protected header: exact `typ = "at+jwt"`, exact `alg = "EdDSA"`, bounded `kid`,
//!   no header-supplied keys (`jwk`/`jku`/`x5u`/`x5c`), no `crit` or `b64`.
//! - Unique JSON keys at every nesting level for headers, payloads, JWKS, and policies.
//! - Canonical base64url without padding for all three compact JWS segments.
//! - RFC 8037 public `OKP`/`Ed25519` JWKS keys only, rejecting private fields,
//!   duplicate `kid`s, and weak small-order points.
//! - Strict Ed25519 signature verification (`ed25519-dalek` `verify_strict`).
//! - Checked timestamp arithmetic, ordering, maximum lifetime cap, and bounded clock skew.

#![forbid(unsafe_code)]

pub mod error;
pub mod json_strict;
pub mod jwks;
pub mod policy;
pub mod verify;

pub use error::{JsonStrictError, JwksError, PolicyError, VerifyError};
pub use jwks::Jwks;
pub use policy::Policy;
pub use verify::{
    MAX_VERIFIED_OUTPUT_BYTES, VERIFIED_CLAIMS_SCHEMA_VERSION, VerifiedClaims, verify_jwt,
};
