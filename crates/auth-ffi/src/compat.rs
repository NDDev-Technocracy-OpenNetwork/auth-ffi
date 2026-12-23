//! Deprecated 0.3.0 C ABI compatibility aliases (`nddev_auth_v1_*` and `NDDEV_AUTH_*`).
//!
//! Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify.h` and
//! `oxi_auth_verify_v1_*` instead.

use std::ffi::c_char;

use crate::{
    OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL, OXI_AUTH_VERIFY_STATUS_BUSY,
    OXI_AUTH_VERIFY_STATUS_INTERNAL, OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT,
    OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE, OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN,
    OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE, OXI_AUTH_VERIFY_STATUS_OK,
    OXI_AUTH_VERIFY_V1_ABI_VERSION, OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES,
    oxi_auth_verify_v1_abi_version, oxi_auth_verify_v1_close, oxi_auth_verify_v1_open,
    oxi_auth_verify_v1_reason_name, oxi_auth_verify_v1_refresh, oxi_auth_verify_v1_verify,
    oxi_auth_verify_v1_verify_with_reason,
};

/// Deprecated alias for `OXI_AUTH_VERIFY_V1_ABI_VERSION`.
pub const NDDEV_AUTH_V1_ABI_VERSION: u32 = 0x0001_0002;
/// Deprecated alias for `OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES`.
pub const NDDEV_AUTH_V1_MAX_OUTPUT_BYTES: usize = 16_384;

/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_OK`.
pub const NDDEV_AUTH_STATUS_OK: i32 = 0;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT`.
pub const NDDEV_AUTH_STATUS_INVALID_ARGUMENT: i32 = 1;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE`.
pub const NDDEV_AUTH_STATUS_INVALID_HANDLE: i32 = 2;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE`.
pub const NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE: i32 = 3;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN`.
pub const NDDEV_AUTH_STATUS_INVALID_TOKEN: i32 = 4;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL`.
pub const NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL: i32 = 5;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_BUSY`.
pub const NDDEV_AUTH_STATUS_BUSY: i32 = 6;
/// Deprecated alias for `OXI_AUTH_VERIFY_STATUS_INTERNAL`.
pub const NDDEV_AUTH_STATUS_INTERNAL: i32 = 7;

/// `token_size`
pub const NDDEV_AUTH_REASON_TOKEN_SIZE: i32 = 101;
/// `token_format`
pub const NDDEV_AUTH_REASON_TOKEN_FORMAT: i32 = 102;
/// `token_encoding`
pub const NDDEV_AUTH_REASON_TOKEN_ENCODING: i32 = 103;
/// `header_json`
pub const NDDEV_AUTH_REASON_HEADER_JSON: i32 = 201;
/// `header_fields`
pub const NDDEV_AUTH_REASON_HEADER_FIELDS: i32 = 202;
/// `header_typ`
pub const NDDEV_AUTH_REASON_HEADER_TYP: i32 = 203;
/// `header_alg`
pub const NDDEV_AUTH_REASON_HEADER_ALG: i32 = 204;
/// `header_kid`
pub const NDDEV_AUTH_REASON_HEADER_KID: i32 = 205;
/// `key_unknown`
pub const NDDEV_AUTH_REASON_KEY_UNKNOWN: i32 = 301;
/// `signature`
pub const NDDEV_AUTH_REASON_SIGNATURE: i32 = 302;
/// `payload_json`
pub const NDDEV_AUTH_REASON_PAYLOAD_JSON: i32 = 401;
/// `iss_missing`
pub const NDDEV_AUTH_REASON_ISS_MISSING: i32 = 411;
/// `iss_invalid`
pub const NDDEV_AUTH_REASON_ISS_INVALID: i32 = 412;
/// `iss_mismatch`
pub const NDDEV_AUTH_REASON_ISS_MISMATCH: i32 = 413;
/// `aud_missing`
pub const NDDEV_AUTH_REASON_AUD_MISSING: i32 = 421;
/// `aud_invalid`
pub const NDDEV_AUTH_REASON_AUD_INVALID: i32 = 422;
/// `aud_mismatch`
pub const NDDEV_AUTH_REASON_AUD_MISMATCH: i32 = 423;
/// `token_use_missing`
pub const NDDEV_AUTH_REASON_TOKEN_USE_MISSING: i32 = 431;
/// `token_use_invalid`
pub const NDDEV_AUTH_REASON_TOKEN_USE_INVALID: i32 = 432;
/// `token_use_mismatch`
pub const NDDEV_AUTH_REASON_TOKEN_USE_MISMATCH: i32 = 433;
/// `principal_kind_missing`
pub const NDDEV_AUTH_REASON_PRINCIPAL_KIND_MISSING: i32 = 441;
/// `principal_kind_invalid`
pub const NDDEV_AUTH_REASON_PRINCIPAL_KIND_INVALID: i32 = 442;
/// `principal_kind_unknown`
pub const NDDEV_AUTH_REASON_PRINCIPAL_KIND_UNKNOWN: i32 = 443;
/// `principal_kind_not_allowed`
pub const NDDEV_AUTH_REASON_PRINCIPAL_KIND_NOT_ALLOWED: i32 = 444;
/// `client_id_missing`
pub const NDDEV_AUTH_REASON_CLIENT_ID_MISSING: i32 = 451;
/// `client_id_invalid`
pub const NDDEV_AUTH_REASON_CLIENT_ID_INVALID: i32 = 452;
/// `jti_missing`
pub const NDDEV_AUTH_REASON_JTI_MISSING: i32 = 461;
/// `jti_invalid`
pub const NDDEV_AUTH_REASON_JTI_INVALID: i32 = 462;
/// `sub_missing`
pub const NDDEV_AUTH_REASON_SUB_MISSING: i32 = 471;
/// `sub_invalid`
pub const NDDEV_AUTH_REASON_SUB_INVALID: i32 = 472;
/// `sub_kind_mismatch`
pub const NDDEV_AUTH_REASON_SUB_KIND_MISMATCH: i32 = 473;
/// `tenant_id_missing`
pub const NDDEV_AUTH_REASON_TENANT_ID_MISSING: i32 = 481;
/// `tenant_id_invalid`
pub const NDDEV_AUTH_REASON_TENANT_ID_INVALID: i32 = 482;
/// `tenant_id_mismatch`
pub const NDDEV_AUTH_REASON_TENANT_ID_MISMATCH: i32 = 483;
/// `place_id_missing`
pub const NDDEV_AUTH_REASON_PLACE_ID_MISSING: i32 = 491;
/// `place_id_invalid`
pub const NDDEV_AUTH_REASON_PLACE_ID_INVALID: i32 = 492;
/// `place_id_mismatch`
pub const NDDEV_AUTH_REASON_PLACE_ID_MISMATCH: i32 = 493;
/// `sid_missing`
pub const NDDEV_AUTH_REASON_SID_MISSING: i32 = 501;
/// `sid_invalid`
pub const NDDEV_AUTH_REASON_SID_INVALID: i32 = 502;
/// `sid_forbidden`
pub const NDDEV_AUTH_REASON_SID_FORBIDDEN: i32 = 503;
/// `membership_ver_missing`
pub const NDDEV_AUTH_REASON_MEMBERSHIP_VER_MISSING: i32 = 511;
/// `membership_ver_invalid`
pub const NDDEV_AUTH_REASON_MEMBERSHIP_VER_INVALID: i32 = 512;
/// `scopes_missing`
pub const NDDEV_AUTH_REASON_SCOPES_MISSING: i32 = 521;
/// `scopes_invalid`
pub const NDDEV_AUTH_REASON_SCOPES_INVALID: i32 = 522;
/// `amr_invalid`
pub const NDDEV_AUTH_REASON_AMR_INVALID: i32 = 532;
/// `auth_time_missing`
pub const NDDEV_AUTH_REASON_AUTH_TIME_MISSING: i32 = 541;
/// `auth_time_invalid`
pub const NDDEV_AUTH_REASON_AUTH_TIME_INVALID: i32 = 542;
/// `auth_time_in_future`
pub const NDDEV_AUTH_REASON_AUTH_TIME_IN_FUTURE: i32 = 543;
/// `iat_missing`
pub const NDDEV_AUTH_REASON_IAT_MISSING: i32 = 551;
/// `iat_invalid`
pub const NDDEV_AUTH_REASON_IAT_INVALID: i32 = 552;
/// `iat_in_future`
pub const NDDEV_AUTH_REASON_IAT_IN_FUTURE: i32 = 553;
/// `nbf_missing`
pub const NDDEV_AUTH_REASON_NBF_MISSING: i32 = 561;
/// `nbf_invalid`
pub const NDDEV_AUTH_REASON_NBF_INVALID: i32 = 562;
/// `nbf_in_future`
pub const NDDEV_AUTH_REASON_NBF_IN_FUTURE: i32 = 563;
/// `exp_missing`
pub const NDDEV_AUTH_REASON_EXP_MISSING: i32 = 571;
/// `exp_invalid`
pub const NDDEV_AUTH_REASON_EXP_INVALID: i32 = 572;
/// `expired`
pub const NDDEV_AUTH_REASON_EXPIRED: i32 = 573;
/// `time_order`
pub const NDDEV_AUTH_REASON_TIME_ORDER: i32 = 581;
/// `lifetime`
pub const NDDEV_AUTH_REASON_LIFETIME: i32 = 582;
/// `cnf_invalid`
pub const NDDEV_AUTH_REASON_CNF_INVALID: i32 = 592;

const _: () = {
    assert!(NDDEV_AUTH_V1_ABI_VERSION == OXI_AUTH_VERIFY_V1_ABI_VERSION);
    assert!(NDDEV_AUTH_V1_MAX_OUTPUT_BYTES == OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES);
    assert!(NDDEV_AUTH_STATUS_OK == OXI_AUTH_VERIFY_STATUS_OK);
    assert!(NDDEV_AUTH_STATUS_INVALID_ARGUMENT == OXI_AUTH_VERIFY_STATUS_INVALID_ARGUMENT);
    assert!(NDDEV_AUTH_STATUS_INVALID_HANDLE == OXI_AUTH_VERIFY_STATUS_INVALID_HANDLE);
    assert!(NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE == OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE);
    assert!(NDDEV_AUTH_STATUS_INVALID_TOKEN == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN);
    assert!(NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL == OXI_AUTH_VERIFY_STATUS_BUFFER_TOO_SMALL);
    assert!(NDDEV_AUTH_STATUS_BUSY == OXI_AUTH_VERIFY_STATUS_BUSY);
    assert!(NDDEV_AUTH_STATUS_INTERNAL == OXI_AUTH_VERIFY_STATUS_INTERNAL);
};

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_abi_version`.
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_abi_version() -> u32 {
    oxi_auth_verify_v1_abi_version()
}

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_open`.
///
/// # Safety
/// Same safety contract as `oxi_auth_verify_v1_open`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nddev_auth_v1_open(
    policy: *const u8,
    policy_len: usize,
    out_handle: *mut u64,
) -> i32 {
    // SAFETY: delegates directly with the same caller safety contract.
    unsafe { oxi_auth_verify_v1_open(policy, policy_len, out_handle) }
}

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_refresh`.
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_refresh(handle: u64) -> i32 {
    oxi_auth_verify_v1_refresh(handle)
}

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_verify`.
///
/// # Safety
/// Same safety contract as `oxi_auth_verify_v1_verify`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nddev_auth_v1_verify(
    handle: u64,
    jwt: *const u8,
    jwt_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
) -> i32 {
    // SAFETY: delegates directly with the same caller safety contract.
    unsafe { oxi_auth_verify_v1_verify(handle, jwt, jwt_len, out, capacity, written) }
}

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_verify_with_reason`.
///
/// # Safety
/// Same safety contract as `oxi_auth_verify_v1_verify_with_reason`.
#[unsafe(no_mangle)]
pub unsafe extern "C" fn nddev_auth_v1_verify_with_reason(
    handle: u64,
    jwt: *const u8,
    jwt_len: usize,
    out: *mut u8,
    capacity: usize,
    written: *mut usize,
    reason: *mut i32,
) -> i32 {
    // SAFETY: delegates directly with the same caller safety contract.
    unsafe {
        oxi_auth_verify_v1_verify_with_reason(handle, jwt, jwt_len, out, capacity, written, reason)
    }
}

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_reason_name`.
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_reason_name(reason: i32) -> *const c_char {
    oxi_auth_verify_v1_reason_name(reason)
}

/// Deprecated in 0.4.0; planned removal in 1.0.0. Use `oxi_auth_verify_v1_close`.
#[unsafe(no_mangle)]
pub extern "C" fn nddev_auth_v1_close(handle: u64) -> i32 {
    oxi_auth_verify_v1_close(handle)
}

#[cfg(test)]
mod tests {
    use oxi_auth_verify_core::Reason;

    #[test]
    fn compat_reason_numbers_match_the_verifier() {
        let source = include_str!("compat.rs");
        for reason in Reason::ALL
            .iter()
            .filter(|r| !r.as_str().starts_with("jwks_"))
        {
            let name = reason.as_str().to_uppercase();
            let line = format!(
                "pub const NDDEV_AUTH_REASON_{name}: i32 = {};\n",
                *reason as i32
            );
            assert!(source.contains(&line), "{line}");
        }
    }
}
