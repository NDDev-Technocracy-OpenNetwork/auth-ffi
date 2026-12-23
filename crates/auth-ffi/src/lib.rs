//! C ABI of the access token verifier (`oxi_auth_verify`).
//!
//! All checks of tokens and keys are in the `oxi-auth-verify-core` crate, which has no
//! unsafe code. Unsafe code here only reads and writes the buffers of the caller.

mod compat;
mod policy;
mod reasons;
mod registry;
mod runtime;
mod verifier;

use std::collections::BTreeMap;
use std::ffi::{CStr, CString, c_char};
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;
use std::sync::LazyLock;

use oxi_auth_verify_core::{MAX_TOKEN_BYTES, Reason};

pub use crate::compat::*;
pub use crate::reasons::*;
use crate::policy::{MAX_POLICY_BYTES, Policy};
use crate::registry::{get_handle, insert_handle, remove_handle};
use crate::verifier::VerifierEntry;

/// ABI version: major in the upper 16 bits, minor in the lower 16 bits.
///
/// 1.1 added `verify_with_reason` and `reason_name`, and changed the policy and the answer
/// (`schema_version` 2).
/// 1.2 added ML-DSA-44 and ML-DSA-65 verification, optional `cnf_jkt`
/// (`OXI_AUTH_VERIFY_REASON_CNF_INVALID`), removed `guest` and `kiosk`, and moved the answer to
/// `schema_version` 3.
pub const OXI_AUTH_VERIFY_V1_ABI_VERSION: u32 = 0x0001_0002;

/// Maximum length of an answer in bytes. A buffer of this size is always large enough.
pub const OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES: usize = 16_384;

// An answer has the fields of the token and a few short names, never twice as much.
const _: () = assert!(OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES >= 2 * MAX_TOKEN_BYTES);

/// Operation succeeded.
pub const OXI_AUTH_VERIFY_STATUS_OK: i32 = 0;
/// Invalid pointer, length, overlap, or malformed policy JSON.
pub const OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT: i32 = 1;
/// Unknown, zero, or already-closed verifier handle.
pub const OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE: i32 = 2;
/// There are no keys yet, or they are too old (`keys_unavailable` in the contract). This says
/// nothing about the token: answer its sender with HTTP 503, not with 401.
pub const OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE: i32 = 3;
/// The token is not valid. This is all that its sender may learn.
pub const OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN: i32 = 4;
/// Caller output buffer was too small (exact required byte count stored in `*written`).
pub const OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL: i32 = 5;
/// Handle registry capacity reached or background subsystem busy.
pub const OXI_AUTH_VERIFY_STATUS_BUSY: i32 = 6;
/// Internal error, panic across FFI boundary, or forked-process runtime misuse.
pub const OXI_AUTH_VERIFY_STATUS_INTERNAL: i32 = 7;

/// Returns the ABI version of the library. Compare it with `OXI_AUTH_VERIFY_V1_ABI_VERSION`: the
/// major version must be equal, the minor version of the library must not be lower.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_auth_verify_v1_abi_version() -> u32 {
    OXI_AUTH_VERIFY_V1_ABI_VERSION
}

/// Opens a new verifier handle from a UTF-8 JSON policy buffer.
///
/// A policy with an unknown, repeated or `null` setting is refused with
/// `OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT`. This includes `required_tenant` and the other
/// settings that only release 0.1 knew.
///
/// Copies and validates `policy[0..policy_len]` during the call; the buffer is
/// never retained after return. On error, writes `0` to `*out_handle` when valid.
///
/// # Safety
/// - `out_handle` must be a valid, aligned, writable pointer to a `uint64_t`.
/// - `policy` must point to at least `policy_len` readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_auth_verify_v1_open(
    policy: *const u8,
    policy_len: usize,
    out_handle: *mut u64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_handle.is_null() || !out_handle.is_aligned() {
            return OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT;
        }
        // SAFETY: `out_handle` is non-null, properly aligned, and caller-owned per C contract.
        unsafe {
            *out_handle = 0;
        }

        if policy.is_null()
            || policy_len == 0
            || policy_len > MAX_POLICY_BYTES
            || policy_len >= isize::MAX as usize
        {
            return OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT;
        }

        // SAFETY: `policy` is non-null and `policy_len` is bounded below `isize::MAX`.
        let policy_bytes = unsafe { std::slice::from_raw_parts(policy, policy_len) };
        let Some(parsed) = Policy::from_json(policy_bytes) else {
            return OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT;
        };

        let entry = match VerifierEntry::open(parsed) {
            Ok(e) => e,
            Err(code) => return code,
        };

        match insert_handle(std::sync::Arc::clone(&entry)) {
            Ok(handle) => {
                // SAFETY: `out_handle` was validated above.
                unsafe {
                    *out_handle = handle;
                }
                OXI_AUTH_VERIFY_STATUS_OK
            }
            Err(code) => {
                entry.close_and_drain();
                code
            }
        }
    }))
    .unwrap_or(OXI_AUTH_VERIFY_STATUS_INTERNAL)
}

/// Enqueues or coalesces an asynchronous JWKS refresh for `handle`.
///
/// Never blocks on network I/O. For offline static-JWKS handles, returns `OK`.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_auth_verify_v1_refresh(handle: u64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| match get_handle(handle) {
        Ok(entry) => entry.trigger_refresh(),
        Err(code) => code,
    }))
    .unwrap_or(OXI_AUTH_VERIFY_STATUS_INTERNAL)
}

/// Checks an access token with the keys that are already loaded.
///
/// - Never uses the network and never waits for it.
/// - Writes the answer as UTF-8 JSON without a NUL into `out` and its length into `*written`.
/// - With `out == NULL && capacity == 0` it only reports the length: for a valid token it sets
///   `*written` and returns `OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL`.
/// - On all other errors it sets `*written = 0` and does not touch `out`.
///
/// The answer says who is calling. It does not say what the caller may do, and the token may
/// have been revoked.
///
/// # Safety
/// - `written` must be a valid, aligned, writable pointer to a `size_t`.
/// - `jwt` must point to at least `jwt_len` readable bytes for the duration of the call.
/// - When `capacity > 0`, `out` must point to at least `capacity` writable bytes disjoint from `jwt`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_auth_verify_v1_verify(
    handle: u64,
    jwt: *const u8,
    jwt_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    // SAFETY: the caller keeps the same promises.
    unsafe { verify(handle, jwt, jwt_len, out, capacity, written).0 }
}

/// Does the same as `oxi_auth_verify_v1_verify` and also reports why a token was refused.
///
/// The reason is for your log. **Never show it to the sender of the token**: it helps someone
/// who is trying to build one. The sender only learns that the token is not valid.
///
/// `*reason` is one of the `OXI_AUTH_VERIFY_REASON_*` numbers when the function returns
/// `OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN`, and 0 in all other cases. New reasons may be added.
///
/// # Safety
/// - The same as for `oxi_auth_verify_v1_verify`.
/// - `reason` must be a valid, aligned, writable pointer to an `int32_t`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn oxi_auth_verify_v1_verify_with_reason(
    handle: u64,
    jwt: *const u8,
    jwt_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
    reason: *mut i32,
) -> i32 {
    if reason.is_null() || !reason.is_aligned() {
        if !written.is_null() && written.is_aligned() {
            // SAFETY: `written` is non-null, properly aligned, and caller-owned per C contract.
            unsafe { *written = 0 };
        }
        return OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT;
    }
    // SAFETY: the caller keeps the same promises, and `reason` was checked above.
    unsafe {
        let (status, why) = verify(handle, jwt, jwt_len, out, capacity, written);
        *reason = why.map_or(0, |why| why as i32);
        status
    }
}

/// Returns the name of a reason, such as `expired`, for your log.
///
/// The text is NUL-terminated ASCII, belongs to the library and must not be freed. It stays
/// valid as long as the library is loaded. For 0 it is `none`, for an unknown number `unknown`.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_auth_verify_v1_reason_name(reason: i32) -> *const c_char {
    static NAMES: LazyLock<BTreeMap<i32, CString>> = LazyLock::new(|| {
        let name = |reason: &Reason| CString::new(reason.as_str()).unwrap_or_default();
        Reason::ALL.iter().map(|reason| (*reason as i32, name(reason))).collect()
    });
    const NONE: &CStr = c"none";
    const UNKNOWN: &CStr = c"unknown";
    catch_unwind(|| match reason {
        0 => NONE.as_ptr(),
        _ => NAMES.get(&reason).map_or(UNKNOWN.as_ptr(), |name| name.as_ptr()),
    })
    .unwrap_or(UNKNOWN.as_ptr())
}

/// # Safety
/// The same as for `oxi_auth_verify_v1_verify`.
unsafe fn verify(
    handle: u64,
    jwt: *const u8,
    jwt_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> (i32, Option<Reason>) {
    const INVALID_ARGUMENT: (i32, Option<Reason>) = (OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT, None);
    catch_unwind(AssertUnwindSafe(|| {
        if written.is_null() || !written.is_aligned() {
            return INVALID_ARGUMENT;
        }
        // SAFETY: `written` is non-null, properly aligned, and caller-owned per C contract.
        unsafe {
            *written = 0;
        }

        // An empty or a very long token is the fault of its sender, not of the caller. The
        // verifier refuses it. Here only impossible arguments are refused.
        if (jwt.is_null() && jwt_len != 0)
            || (out.is_null() && capacity != 0)
            || jwt_len >= isize::MAX as usize
            || capacity >= isize::MAX as usize
            || ranges_overlap(jwt as usize, jwt_len, out as usize, capacity)
        {
            return INVALID_ARGUMENT;
        }

        let entry = match get_handle(handle) {
            Ok(entry) => entry,
            Err(status) => return (status, None),
        };

        let token = if jwt_len == 0 {
            &[]
        } else {
            // SAFETY: `jwt` is non-null, `jwt_len < isize::MAX`, and the bytes are only read.
            unsafe { std::slice::from_raw_parts(jwt, jwt_len) }
        };
        let answer = match entry.verify(token) {
            Ok(answer) => answer,
            Err(failure) => return failure,
        };

        // SAFETY: `written` was validated above. `out` is non-null, does not overlap `jwt`, and
        // has room for the whole answer.
        unsafe {
            *written = answer.len();
            if out.is_null() || answer.len() > capacity {
                return (OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL, None);
            }
            ptr::copy_nonoverlapping(answer.as_ptr(), out, answer.len());
        }
        (OXI_AUTH_VERIFY_STATUS_OK, None)
    }))
    .unwrap_or((OXI_AUTH_VERIFY_STATUS_INTERNAL, None))
}

/// Closes a verifier handle, barring new calls, cancelling background refresh,
/// draining outstanding tasks, and joining the worker thread on the last URI handle.
///
/// Repeated closes return `OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE`.
#[unsafe(no_mangle)]
pub extern "C" fn oxi_auth_verify_v1_close(handle: u64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| match remove_handle(handle) {
        Ok(entry) => {
            entry.close_and_drain();
            OXI_AUTH_VERIFY_STATUS_OK
        }
        Err(code) => code,
    }))
    .unwrap_or(OXI_AUTH_VERIFY_STATUS_INTERNAL)
}

fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_len > 0 && b_len > 0 && a_start < b_end && b_start < a_end
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    #[test]
    fn open_cleans_up_background_worker_when_registry_is_full() {
        let sk = Ed25519KeyPair::from_seed_unchecked(&[0x55u8; 32]).expect("ed25519 seed");
        let x = URL_SAFE_NO_PAD.encode(sk.public_key().as_ref());
        let static_policy = format!(
            r#"{{"issuer":"https://issuer.example.test","audience":"https://api.example.test","allowed_principal_kinds":["interactive"],"static_jwks":{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}"}}]}}}}"#
        );
        let uri_policy = br#"{"issuer":"https://issuer.example.test","audience":"https://api.example.test","allowed_principal_kinds":["interactive"],"jwks_uri":"https://127.0.0.1:1/jwks.json"}"#;

        let mut handles = Vec::with_capacity(4096);
        for _ in 0..4096 {
            let mut h: u64 = 0;
            let rc = unsafe {
                oxi_auth_verify_v1_open(static_policy.as_ptr(), static_policy.len(), &raw mut h)
            };
            assert_eq!(rc, OXI_AUTH_VERIFY_STATUS_OK);
            assert_ne!(h, 0);
            handles.push(h);
        }

        // 4097th URI-enabled handle must fail with BUSY and cleanly drain/release its worker!
        let mut overflow_h: u64 = 999;
        let rc = unsafe {
            oxi_auth_verify_v1_open(uri_policy.as_ptr(), uri_policy.len(), &raw mut overflow_h)
        };
        assert_eq!(rc, OXI_AUTH_VERIFY_STATUS_BUSY);
        assert_eq!(overflow_h, 0);
        assert_eq!(
            runtime::active_worker_handles(),
            0,
            "failed open must drain background task and release shared runtime"
        );

        for h in handles {
            assert_eq!(oxi_auth_verify_v1_close(h), OXI_AUTH_VERIFY_STATUS_OK);
        }
    }
}
