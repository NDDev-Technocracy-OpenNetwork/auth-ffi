//! Checks access tokens and says **who** is calling: which person, service, guest or kiosk,
//! in which organization and at which place.
//!
//! It does not say what the caller may do, and it cannot know that a token was revoked. Both
//! are for your application to check.
//!
//! The rules are in the access token contract, `docs/access-token.md` in the repository. The
//! ids of rules, such as `D5`, are the same here and there.
//!
//! - [`verify_access_token`] checks everything.
//! - [`verify_signed`] is the lower layer: form and signature of a token of any `typ`.
//! - [`KeySet`] reads a downloaded JWK Set. Keys can also come from anywhere else, as
//!   [`PublicKey`].
//!
//! The modules [`jwks`], [`policy`], [`verify`], [`json_strict`] and [`error`] belong to the
//! token format of release 0.1. They go away before release 0.2.0.

#![forbid(unsafe_code)]

mod access;
mod json;
mod keys;
mod reason;
mod refuse;
mod signed;

pub mod error;
pub mod json_strict;
pub mod jwks;
pub mod policy;
pub mod verify;

pub use access::{
    ACCESS_TOKEN_TYP, AccessPolicy, AccessToken, InvalidPolicy, PrincipalKind, verify_access_token,
};
pub use keys::{KeySet, PublicKey};
pub use reason::{Reason, Refused};
pub use signed::{MAX_TOKEN_BYTES, SignedToken, verify_signed};

pub use error::{JsonStrictError, JwksError, PolicyError, VerifyError};
pub use jwks::Jwks;
pub use policy::Policy;
pub use verify::{
    MAX_VERIFIED_OUTPUT_BYTES, VERIFIED_CLAIMS_SCHEMA_VERSION, VerifiedClaims, verify_jwt,
};
