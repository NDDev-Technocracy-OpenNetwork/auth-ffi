//! Compatibility for clients using the 0.3.0 crate name.
//! Switch to `oxi-auth-verify-core` and import from `oxi_auth_verify_core`
//! before the planned removal in 1.0.0.

#![forbid(unsafe_code)]
#![deprecated(
    since = "0.4.0",
    note = "use oxi-auth-verify-core instead, planned removal in 1.0.0"
)]

pub use oxi_auth_verify_core::*;
