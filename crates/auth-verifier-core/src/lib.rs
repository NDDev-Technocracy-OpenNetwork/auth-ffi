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

#![forbid(unsafe_code)]

mod access;
mod json;
mod keys;
mod reason;
mod refuse;
mod signed;

pub use access::{
    ACCESS_TOKEN_TYP, AccessPolicy, AccessToken, InvalidPolicy, PrincipalKind, verify_access_token,
};
pub use keys::{KeySet, PublicKey};
pub use reason::{Reason, Refused};
pub use signed::{MAX_TOKEN_BYTES, SignedToken, verify_signed};
