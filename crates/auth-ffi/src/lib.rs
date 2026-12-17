//! Thin C-ABI adapter for the `NDDev` v1 Ed25519 (`EdDSA`) `at+jwt` verifier.
//!
//! All cryptographic verification and policy/JWKS validation lives in the
//! `#![forbid(unsafe_code)]` `nddev-auth-verifier-core` crate. Unsafe code in this
//! crate is strictly confined to validating and copying caller-owned FFI byte slices
//! at the `extern "C"` boundary.

mod registry;
mod runtime;
mod verifier;

use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr;

use nddev_auth_verifier_core::policy::HARD_MAX_TOKEN_BYTES;
use nddev_auth_verifier_core::policy::MAX_POLICY_BYTES;
use nddev_auth_verifier_core::{MAX_VERIFIED_OUTPUT_BYTES, Policy};

use crate::registry::{get_handle, insert_handle, remove_handle};
use crate::verifier::VerifierEntry;

/// ABI version constant (`0x00010000` = v1.0).
pub const NDDEV_AUTH_V1_ABI_VERSION: u32 = 0x0001_0000;

/// Published maximum UTF-8 JSON output byte length for `nddev_auth_v1_verify`.
pub const NDDEV_AUTH_V1_MAX_OUTPUT_BYTES: usize = 16_384;

const _: () = assert!(NDDEV_AUTH_V1_MAX_OUTPUT_BYTES == MAX_VERIFIED_OUTPUT_BYTES);

/// Operation succeeded.
pub const NDDEV_AUTH_STATUS_OK: i32 = 0;
/// Invalid pointer, length, overlap, or malformed policy JSON.
pub const NDDEV_AUTH_STATUS_INVALID_ARGUMENT: i32 = 1;
/// Unknown, zero, or already-closed verifier handle.
pub const NDDEV_AUTH_STATUS_INVALID_HANDLE: i32 = 2;
/// JWKS cache is cold or past its hard expiry cutoff.
pub const NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE: i32 = 3;
/// Token failed structural, cryptographic, header, or claim validation.
pub const NDDEV_AUTH_STATUS_INVALID_TOKEN: i32 = 4;
/// Caller output buffer was too small (exact required byte count stored in `*written`).
pub const NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL: i32 = 5;
/// Handle registry capacity reached or background subsystem busy.
pub const NDDEV_AUTH_STATUS_BUSY: i32 = 6;
/// Internal error, panic across FFI boundary, or forked-process runtime misuse.
pub const NDDEV_AUTH_STATUS_INTERNAL: i32 = 7;

/// Returns the ABI version (`0x00010000`).
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_abi_version() -> u32 {
    NDDEV_AUTH_V1_ABI_VERSION
}

/// Opens a new verifier handle from a UTF-8 JSON policy buffer.
///
/// Copies and validates `policy[0..policy_len]` during the call; the buffer is
/// never retained after return. On error, writes `0` to `*out_handle` when valid.
///
/// # Safety
/// - `out_handle` must be a valid, aligned, writable pointer to a `uint64_t`.
/// - `policy` must point to at least `policy_len` readable bytes for the duration of the call.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nddev_auth_v1_open(
    policy: *const u8,
    policy_len: usize,
    out_handle: *mut u64,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if out_handle.is_null() || !out_handle.is_aligned() {
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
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
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
        }

        // SAFETY: `policy` is non-null and `policy_len` is bounded below `isize::MAX`.
        let policy_bytes = unsafe { std::slice::from_raw_parts(policy, policy_len) };
        let Ok(parsed) = Policy::from_json_bytes(policy_bytes) else {
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
        };

        let entry = match VerifierEntry::open(parsed) {
            Ok(e) => e,
            Err(code) => return code,
        };

        match insert_handle(entry) {
            Ok(handle) => {
                // SAFETY: `out_handle` was validated above.
                unsafe {
                    *out_handle = handle;
                }
                NDDEV_AUTH_STATUS_OK
            }
            Err(code) => code,
        }
    }))
    .unwrap_or(NDDEV_AUTH_STATUS_INTERNAL)
}

/// Enqueues or coalesces an asynchronous JWKS refresh for `handle`.
///
/// Never blocks on network I/O. For offline static-JWKS handles, returns `OK`.
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_refresh(handle: u64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| match get_handle(handle) {
        Ok(entry) => entry.trigger_refresh(),
        Err(code) => code,
    }))
    .unwrap_or(NDDEV_AUTH_STATUS_INTERNAL)
}

/// Verifies a compact `at+jwt` Ed25519 token locally against the handle's atomic JWKS snapshot.
///
/// - Never performs network I/O or blocks on locks.
/// - Writes bounded UTF-8 JSON (excluding NUL) into `out` and sets `*written`.
/// - Calling with `out == NULL && capacity == 0` performs a size query: on a valid
///   token, sets `*written` to the exact required byte length and returns
///   `NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL`.
/// - On all other errors, sets `*written = 0` and writes zero bytes to `out`.
///
/// # Safety
/// - `written` must be a valid, aligned, writable pointer to a `size_t`.
/// - `jwt` must point to at least `jwt_len` readable bytes for the duration of the call.
/// - When `capacity > 0`, `out` must point to at least `capacity` writable bytes disjoint from `jwt`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nddev_auth_v1_verify(
    handle: u64,
    jwt: *const u8,
    jwt_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    catch_unwind(AssertUnwindSafe(|| {
        if written.is_null() || !written.is_aligned() {
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
        }
        // SAFETY: `written` is non-null, properly aligned, and caller-owned per C contract.
        unsafe {
            *written = 0;
        }

        if jwt.is_null()
            || jwt_len == 0
            || jwt_len > HARD_MAX_TOKEN_BYTES
            || jwt_len >= isize::MAX as usize
            || capacity >= isize::MAX as usize
        {
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
        }
        if out.is_null() && capacity != 0 {
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
        }
        if !out.is_null() && capacity > 0 && ranges_overlap(jwt as usize, jwt_len, out as usize, capacity) {
            return NDDEV_AUTH_STATUS_INVALID_ARGUMENT;
        }

        let entry = match get_handle(handle) {
            Ok(e) => e,
            Err(code) => return code,
        };

        // SAFETY: `jwt` is non-null, bounded <= HARD_MAX_TOKEN_BYTES < isize::MAX, and read-only.
        let jwt_slice = unsafe { std::slice::from_raw_parts(jwt, jwt_len) };
        let json_bytes = match entry.verify(jwt_slice) {
            Ok(bytes) => bytes,
            Err(code) => return code,
        };

        if json_bytes.len() > capacity || out.is_null() {
            // SAFETY: `written` was validated above.
            unsafe {
                *written = json_bytes.len();
            }
            return NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL;
        }

        // SAFETY: `out` is non-null, non-overlapping with `jwt`, and `capacity >= json_bytes.len()`.
        unsafe {
            ptr::copy_nonoverlapping(json_bytes.as_ptr(), out, json_bytes.len());
            *written = json_bytes.len();
        }
        NDDEV_AUTH_STATUS_OK
    }))
    .unwrap_or(NDDEV_AUTH_STATUS_INTERNAL)
}

/// Closes a verifier handle, barring new calls, cancelling background refresh,
/// draining outstanding tasks, and joining the worker thread on the last URI handle.
///
/// Repeated closes return `NDDEV_AUTH_STATUS_INVALID_HANDLE`.
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_close(handle: u64) -> i32 {
    catch_unwind(AssertUnwindSafe(|| match remove_handle(handle) {
        Ok(entry) => {
            entry.close_and_drain();
            NDDEV_AUTH_STATUS_OK
        }
        Err(code) => code,
    }))
    .unwrap_or(NDDEV_AUTH_STATUS_INTERNAL)
}

fn ranges_overlap(a_start: usize, a_len: usize, b_start: usize, b_len: usize) -> bool {
    let a_end = a_start.saturating_add(a_len);
    let b_end = b_start.saturating_add(b_len);
    a_start < b_end && b_start < a_end
}
