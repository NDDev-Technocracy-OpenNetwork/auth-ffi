//! Numbers of the reasons for a refused token, for the C header. A test compares them with
//! the verifier. The meaning of each one is in `docs/access-token.md`.

/// `token_size`
pub const OXI_AUTH_VERIFY_REASON_TOKEN_SIZE: i32 = 101;
/// `token_format`
pub const OXI_AUTH_VERIFY_REASON_TOKEN_FORMAT: i32 = 102;
/// `token_encoding`
pub const OXI_AUTH_VERIFY_REASON_TOKEN_ENCODING: i32 = 103;
/// `header_json`
pub const OXI_AUTH_VERIFY_REASON_HEADER_JSON: i32 = 201;
/// `header_fields`
pub const OXI_AUTH_VERIFY_REASON_HEADER_FIELDS: i32 = 202;
/// `header_typ`
pub const OXI_AUTH_VERIFY_REASON_HEADER_TYP: i32 = 203;
/// `header_alg`
pub const OXI_AUTH_VERIFY_REASON_HEADER_ALG: i32 = 204;
/// `header_kid`
pub const OXI_AUTH_VERIFY_REASON_HEADER_KID: i32 = 205;
/// `key_unknown`
pub const OXI_AUTH_VERIFY_REASON_KEY_UNKNOWN: i32 = 301;
/// `signature`
pub const OXI_AUTH_VERIFY_REASON_SIGNATURE: i32 = 302;
/// `payload_json`
pub const OXI_AUTH_VERIFY_REASON_PAYLOAD_JSON: i32 = 401;
/// `iss_missing`
pub const OXI_AUTH_VERIFY_REASON_ISS_MISSING: i32 = 411;
/// `iss_invalid`
pub const OXI_AUTH_VERIFY_REASON_ISS_INVALID: i32 = 412;
/// `iss_mismatch`
pub const OXI_AUTH_VERIFY_REASON_ISS_MISMATCH: i32 = 413;
/// `aud_missing`
pub const OXI_AUTH_VERIFY_REASON_AUD_MISSING: i32 = 421;
/// `aud_invalid`
pub const OXI_AUTH_VERIFY_REASON_AUD_INVALID: i32 = 422;
/// `aud_mismatch`
pub const OXI_AUTH_VERIFY_REASON_AUD_MISMATCH: i32 = 423;
/// `token_use_missing`
pub const OXI_AUTH_VERIFY_REASON_TOKEN_USE_MISSING: i32 = 431;
/// `token_use_invalid`
pub const OXI_AUTH_VERIFY_REASON_TOKEN_USE_INVALID: i32 = 432;
/// `token_use_mismatch`
pub const OXI_AUTH_VERIFY_REASON_TOKEN_USE_MISMATCH: i32 = 433;
/// `principal_kind_missing`
pub const OXI_AUTH_VERIFY_REASON_PRINCIPAL_KIND_MISSING: i32 = 441;
/// `principal_kind_invalid`
pub const OXI_AUTH_VERIFY_REASON_PRINCIPAL_KIND_INVALID: i32 = 442;
/// `principal_kind_unknown`
pub const OXI_AUTH_VERIFY_REASON_PRINCIPAL_KIND_UNKNOWN: i32 = 443;
/// `principal_kind_not_allowed`
pub const OXI_AUTH_VERIFY_REASON_PRINCIPAL_KIND_NOT_ALLOWED: i32 = 444;
/// `client_id_missing`
pub const OXI_AUTH_VERIFY_REASON_CLIENT_ID_MISSING: i32 = 451;
/// `client_id_invalid`
pub const OXI_AUTH_VERIFY_REASON_CLIENT_ID_INVALID: i32 = 452;
/// `jti_missing`
pub const OXI_AUTH_VERIFY_REASON_JTI_MISSING: i32 = 461;
/// `jti_invalid`
pub const OXI_AUTH_VERIFY_REASON_JTI_INVALID: i32 = 462;
/// `sub_missing`
pub const OXI_AUTH_VERIFY_REASON_SUB_MISSING: i32 = 471;
/// `sub_invalid`
pub const OXI_AUTH_VERIFY_REASON_SUB_INVALID: i32 = 472;
/// `sub_kind_mismatch`
pub const OXI_AUTH_VERIFY_REASON_SUB_KIND_MISMATCH: i32 = 473;
/// `tenant_id_missing`
pub const OXI_AUTH_VERIFY_REASON_TENANT_ID_MISSING: i32 = 481;
/// `tenant_id_invalid`
pub const OXI_AUTH_VERIFY_REASON_TENANT_ID_INVALID: i32 = 482;
/// `tenant_id_mismatch`
pub const OXI_AUTH_VERIFY_REASON_TENANT_ID_MISMATCH: i32 = 483;
/// `place_id_missing`
pub const OXI_AUTH_VERIFY_REASON_PLACE_ID_MISSING: i32 = 491;
/// `place_id_invalid`
pub const OXI_AUTH_VERIFY_REASON_PLACE_ID_INVALID: i32 = 492;
/// `place_id_mismatch`
pub const OXI_AUTH_VERIFY_REASON_PLACE_ID_MISMATCH: i32 = 493;
/// `sid_missing`
pub const OXI_AUTH_VERIFY_REASON_SID_MISSING: i32 = 501;
/// `sid_invalid`
pub const OXI_AUTH_VERIFY_REASON_SID_INVALID: i32 = 502;
/// `sid_forbidden`
pub const OXI_AUTH_VERIFY_REASON_SID_FORBIDDEN: i32 = 503;
/// `membership_ver_missing`
pub const OXI_AUTH_VERIFY_REASON_MEMBERSHIP_VER_MISSING: i32 = 511;
/// `membership_ver_invalid`
pub const OXI_AUTH_VERIFY_REASON_MEMBERSHIP_VER_INVALID: i32 = 512;
/// `scopes_missing`
pub const OXI_AUTH_VERIFY_REASON_SCOPES_MISSING: i32 = 521;
/// `scopes_invalid`
pub const OXI_AUTH_VERIFY_REASON_SCOPES_INVALID: i32 = 522;
/// `amr_invalid`
pub const OXI_AUTH_VERIFY_REASON_AMR_INVALID: i32 = 532;
/// `auth_time_missing`
pub const OXI_AUTH_VERIFY_REASON_AUTH_TIME_MISSING: i32 = 541;
/// `auth_time_invalid`
pub const OXI_AUTH_VERIFY_REASON_AUTH_TIME_INVALID: i32 = 542;
/// `auth_time_in_future`
pub const OXI_AUTH_VERIFY_REASON_AUTH_TIME_IN_FUTURE: i32 = 543;
/// `iat_missing`
pub const OXI_AUTH_VERIFY_REASON_IAT_MISSING: i32 = 551;
/// `iat_invalid`
pub const OXI_AUTH_VERIFY_REASON_IAT_INVALID: i32 = 552;
/// `iat_in_future`
pub const OXI_AUTH_VERIFY_REASON_IAT_IN_FUTURE: i32 = 553;
/// `nbf_missing`
pub const OXI_AUTH_VERIFY_REASON_NBF_MISSING: i32 = 561;
/// `nbf_invalid`
pub const OXI_AUTH_VERIFY_REASON_NBF_INVALID: i32 = 562;
/// `nbf_in_future`
pub const OXI_AUTH_VERIFY_REASON_NBF_IN_FUTURE: i32 = 563;
/// `exp_missing`
pub const OXI_AUTH_VERIFY_REASON_EXP_MISSING: i32 = 571;
/// `exp_invalid`
pub const OXI_AUTH_VERIFY_REASON_EXP_INVALID: i32 = 572;
/// `expired`
pub const OXI_AUTH_VERIFY_REASON_EXPIRED: i32 = 573;
/// `time_order`
pub const OXI_AUTH_VERIFY_REASON_TIME_ORDER: i32 = 581;
/// `lifetime`
pub const OXI_AUTH_VERIFY_REASON_LIFETIME: i32 = 582;
/// `cnf_invalid`
pub const OXI_AUTH_VERIFY_REASON_CNF_INVALID: i32 = 592;

#[cfg(test)]
mod tests {
    use oxi_auth_verify_core::Reason;

    #[test]
    fn the_numbers_are_those_of_the_verifier() {
        let source = include_str!("reasons.rs");
        for reason in Reason::ALL
            .iter()
            .filter(|r| !r.as_str().starts_with("jwks_"))
        {
            let name = reason.as_str().to_uppercase();
            let line = format!(
                "pub const OXI_AUTH_VERIFY_REASON_{name}: i32 = {};\n",
                *reason as i32
            );
            assert!(source.contains(&line), "{line}");
        }
    }
}
