//! Deterministic generator for `vectors/v1/` conformance corpus and live-timestamped
//! test fixtures for C23, C++23, R, and Mojo bindings.
//!
//! All signing keys emitted here are fixed synthetic test-only seeds — never real secrets.

use std::fs;
use std::path::PathBuf;
use std::time::{SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use serde_json::{Value, json};

const REFERENCE_TIME_UNIX: i64 = 1_800_000_000;
const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "https://api.example.test";

const SEED_K1: [u8; 32] = [
    0x10, 0x11, 0x12, 0x13, 0x14, 0x15, 0x16, 0x17, 0x18, 0x19, 0x1a, 0x1b, 0x1c, 0x1d, 0x1e,
    0x1f, 0x20, 0x21, 0x22, 0x23, 0x24, 0x25, 0x26, 0x27, 0x28, 0x29, 0x2a, 0x2b, 0x2c, 0x2d,
    0x2e, 0x2f,
];

const SEED_K2: [u8; 32] = [
    0x30, 0x31, 0x32, 0x33, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39, 0x3a, 0x3b, 0x3c, 0x3d, 0x3e,
    0x3f, 0x40, 0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4a, 0x4b, 0x4c, 0x4d,
    0x4e, 0x4f,
];

const SEED_UNTRUSTED: [u8; 32] = [
    0x90, 0x91, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98, 0x99, 0x9a, 0x9b, 0x9c, 0x9d, 0x9e,
    0x9f, 0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad,
    0xae, 0xaf,
];

fn sign_raw(header_json: &str, payload_json: &str, sk: &SigningKey) -> String {
    let h = URL_SAFE_NO_PAD.encode(header_json.as_bytes());
    let p = URL_SAFE_NO_PAD.encode(payload_json.as_bytes());
    let signing_input = format!("{h}.{p}");
    let sig = sk.sign(signing_input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{signing_input}.{s}")
}

fn jwk_public(kid: &str, sk: &SigningKey) -> Value {
    json!({
        "kty": "OKP",
        "crv": "Ed25519",
        "kid": kid,
        "use": "sig",
        "alg": "EdDSA",
        "key_ops": ["verify"],
        "x": URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes())
    })
}

#[allow(clippy::too_many_lines, clippy::similar_names)]
fn build_tokens_doc(
    now: i64,
    live_mode: bool,
    k1: &SigningKey,
    k2: &SigningKey,
    untrusted: &SigningKey,
) -> Value {
    let std_hdr_k1 = r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k1"}"#;
    let std_hdr_k2 = r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k2"}"#;
    let base_claims = |iat: i64, nbf: i64, exp: i64| -> String {
        format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-123","client_id":"cli-app","jti":"jti-001","iat":{iat},"nbf":{nbf},"exp":{exp}}}"#
        )
    };

    // Static conformance vectors (`live_mode == false`) exercise exact 1-second
    // clock-skew boundaries against fixed `reference_time_unix`. Live wall-clock
    // smoke vectors (`live_mode == true`) use generous margins so execution time
    // between vector generation and binding verification can never cross a boundary.
    let (
        default_exp_off,
        skew_valid_nbf_off,
        skew_valid_exp_off,
        expired_off,
        expired_boundary_off,
        future_nbf_off,
        future_iat_off,
    ) = if live_mode {
        (1800, 5, -5, -180, -180, 180, 180)
    } else {
        (900, 20, -20, -31, -30, 31, 31)
    };

    let valid_primary_minimal = sign_raw(
        std_hdr_k1,
        &base_claims(now - 60, now - 60, now + default_exp_off),
        k1,
    );
    let valid_primary_full_claims = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":["{AUDIENCE}"],"sub":"user-üñîçødé","client_id":"cli-web","jti":"jti-002","iat":{},"nbf":{},"exp":{},"tenant":"tenant-alpha","sid":"sess-99","purpose":"api_access","scope":"read:items write:items"}}"#,
            now - 30,
            now - 10,
            now + 600
        ),
        k1,
    );
    let valid_primary_scopes_array = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"svc-worker","client_id":"svc-01","jti":"jti-003","iat":{},"nbf":{},"exp":{},"scopes":["metrics:read","jobs:run"]}}"#,
            now - 5,
            now - 5,
            now + 300
        ),
        k1,
    );
    let valid_rotated_k2 = sign_raw(
        std_hdr_k2,
        &base_claims(now - 10, now - 10, now + default_exp_off),
        k2,
    );
    let valid_within_clock_skew_nbf = sign_raw(
        std_hdr_k1,
        &base_claims(now - 10, now + skew_valid_nbf_off, now + default_exp_off),
        k1,
    );
    let valid_within_clock_skew_exp = sign_raw(
        std_hdr_k1,
        &base_claims(now - 300, now - 300, now + skew_valid_exp_off),
        k1,
    );

    // Negative vectors
    let invalid_expired = sign_raw(
        std_hdr_k1,
        &base_claims(now - 600, now - 600, now + expired_off),
        k1,
    );
    let invalid_expired_exact_boundary = sign_raw(
        std_hdr_k1,
        &base_claims(now - 600, now - 600, now + expired_boundary_off),
        k1,
    );
    let invalid_future_nbf = sign_raw(
        std_hdr_k1,
        &base_claims(now - 10, now + future_nbf_off, now + default_exp_off),
        k1,
    );
    let invalid_future_iat = sign_raw(
        std_hdr_k1,
        &base_claims(
            now + future_iat_off,
            now + future_iat_off,
            now + default_exp_off,
        ),
        k1,
    );
    let invalid_lifetime_exceeded =
        sign_raw(std_hdr_k1, &base_claims(now - 10, now - 10, now + 3591), k1);
    let invalid_time_order_nbf_before_iat =
        sign_raw(std_hdr_k1, &base_claims(now - 10, now - 20, now + 900), k1);
    let invalid_time_order_exp_le_nbf =
        sign_raw(std_hdr_k1, &base_claims(now - 10, now + 10, now + 10), k1);
    let invalid_float_exp = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-123","client_id":"cli-app","jti":"jti-float","iat":{},"nbf":{},"exp":{}.0}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );
    let invalid_wrong_issuer = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"https://evil.example.test","aud":"{AUDIENCE}","sub":"user-123","client_id":"cli-app","jti":"jti-iss","iat":{},"nbf":{},"exp":{}}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );
    let invalid_wrong_audience = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"https://other-api.example.test","sub":"user-123","client_id":"cli-app","jti":"jti-aud","iat":{},"nbf":{},"exp":{}}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );
    let invalid_multi_audience_disallowed = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":["{AUDIENCE}","https://extra.example.test"],"sub":"user-123","client_id":"cli-app","jti":"jti-maud","iat":{},"nbf":{},"exp":{}}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );
    let invalid_wrong_typ_jwt = sign_raw(
        r#"{"typ":"JWT","alg":"EdDSA","kid":"k1"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_missing_typ = sign_raw(
        r#"{"alg":"EdDSA","kid":"k1"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_wrong_alg_none = sign_raw(
        r#"{"typ":"at+jwt","alg":"none","kid":"k1"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_wrong_alg_ed25519 = sign_raw(
        r#"{"typ":"at+jwt","alg":"Ed25519","kid":"k1"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_duplicate_header_json_key = sign_raw(
        r#"{"typ":"at+jwt","alg":"none","alg":"EdDSA","kid":"k1"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_duplicate_payload_json_key = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"attacker","sub":"victim","client_id":"cli-app","jti":"jti-dup","iat":{},"nbf":{},"exp":{}}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );
    let injected_jwk = jwk_public("k1", k1);
    let invalid_jwk_header_injection = sign_raw(
        &format!(r#"{{"typ":"at+jwt","alg":"EdDSA","kid":"k1","jwk":{injected_jwk}}}"#),
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_jku_header_injection = sign_raw(
        r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k1","jku":"https://evil.example.test/jwks.json"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_x5u_header_injection = sign_raw(
        r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k1","x5u":"https://evil.example.test/cert.pem"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_x5c_header_injection = sign_raw(
        r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k1","x5c":["AAAA"]}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_crit_header = sign_raw(
        r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k1","crit":["exp"]}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_b64_false_header = sign_raw(
        r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k1","b64":false}"#,
        &base_claims(now - 10, now - 10, now + 900),
        k1,
    );
    let invalid_unknown_kid = sign_raw(
        r#"{"typ":"at+jwt","alg":"EdDSA","kid":"k-unknown"}"#,
        &base_claims(now - 10, now - 10, now + 900),
        untrusted,
    );
    // Tamper last signature character
    let mut tampered_bytes = valid_primary_minimal.as_bytes().to_vec();
    if let Some(last) = tampered_bytes.last_mut() {
        *last = if *last == b'A' { b'B' } else { b'A' };
    }
    let invalid_tampered_signature = String::from_utf8(tampered_bytes).expect("ascii");

    // Non-canonical base64url with padding '='
    let invalid_malformed_base64url_padding = format!("{valid_primary_minimal}=");

    // Non-canonical base64url with non-zero trailing bits in header
    // '{"typ":"at+jwt","alg":"EdDSA","kid":"k1"}' has len 41 (41 % 3 == 2 -> 55 b64 chars, last char has 2 trailing bits)
    let parts: Vec<&str> = valid_primary_minimal.split('.').collect();
    let mut non_canon_hdr = parts[0].as_bytes().to_vec();
    if let Some(last) = non_canon_hdr.last_mut() {
        // Flip lowest bit of last base64url char without changing decoded bytes
        *last = match *last {
            b'A' => b'B',
            b'B' => b'A',
            b'C' => b'D',
            b'D' => b'C',
            b'Q' => b'R',
            other => other.wrapping_add(1),
        };
    }
    let invalid_malformed_base64url_non_canonical = format!(
        "{}.{}.{}",
        String::from_utf8(non_canon_hdr).expect("ascii"),
        parts[1],
        parts[2]
    );

    let invalid_two_segments_truncated = format!("{}.{}", parts[0], parts[1]);
    let invalid_four_segments = format!("{valid_primary_minimal}.extra");

    // Oversized token (> 16 KiB)
    let big_pad = "x".repeat(17_000);
    let invalid_oversized_token = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-123","client_id":"cli-app","jti":"jti-big","iat":{},"nbf":{},"exp":{},"pad":"{big_pad}"}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );

    let invalid_id_token_substitution_nonce = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-123","client_id":"cli-app","jti":"jti-id","nonce":"n-12345","iat":{},"nbf":{},"exp":{}}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );

    let invalid_missing_client_id = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-123","jti":"jti-nocli","iat":{},"nbf":{},"exp":{}}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );

    let invalid_both_scope_and_scopes = sign_raw(
        std_hdr_k1,
        &format!(
            r#"{{"iss":"{ISSUER}","aud":"{AUDIENCE}","sub":"user-123","client_id":"cli-app","jti":"jti-both","iat":{},"nbf":{},"exp":{},"scope":"read","scopes":["read"]}}"#,
            now - 10,
            now - 10,
            now + 900
        ),
        k1,
    );

    json!({
        "schema_version": 1,
        "reference_time_unix": now,
        "policy": {
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "clock_skew_secs": 30,
            "max_token_lifetime_secs": 3600,
            "max_token_bytes": 16384
        },
        "vectors": [
            {
                "name": "valid_primary_minimal",
                "jwks": "primary",
                "token": valid_primary_minimal,
                "expect_valid": true,
                "expected_sub": "user-123",
                "expected_kid": "k1"
            },
            {
                "name": "valid_primary_full_claims",
                "jwks": "primary",
                "token": valid_primary_full_claims,
                "expect_valid": true,
                "expected_sub": "user-üñîçødé",
                "expected_kid": "k1"
            },
            {
                "name": "valid_primary_scopes_array",
                "jwks": "primary",
                "token": valid_primary_scopes_array,
                "expect_valid": true,
                "expected_sub": "svc-worker",
                "expected_kid": "k1"
            },
            {
                "name": "valid_rotated_k2",
                "jwks": "rotated",
                "token": valid_rotated_k2,
                "expect_valid": true,
                "expected_sub": "user-123",
                "expected_kid": "k2"
            },
            {
                "name": "valid_within_clock_skew_nbf",
                "jwks": "primary",
                "token": valid_within_clock_skew_nbf,
                "expect_valid": true,
                "expected_sub": "user-123",
                "expected_kid": "k1"
            },
            {
                "name": "valid_within_clock_skew_exp",
                "jwks": "primary",
                "token": valid_within_clock_skew_exp,
                "expect_valid": true,
                "expected_sub": "user-123",
                "expected_kid": "k1"
            },
            { "name": "invalid_expired", "jwks": "primary", "token": invalid_expired, "expect_valid": false, "reason": "expired" },
            { "name": "invalid_expired_exact_boundary", "jwks": "primary", "token": invalid_expired_exact_boundary, "expect_valid": false, "reason": "expired" },
            { "name": "invalid_future_nbf", "jwks": "primary", "token": invalid_future_nbf, "expect_valid": false, "reason": "not_yet_valid" },
            { "name": "invalid_future_iat", "jwks": "primary", "token": invalid_future_iat, "expect_valid": false, "reason": "issued_in_future" },
            { "name": "invalid_lifetime_exceeded", "jwks": "primary", "token": invalid_lifetime_exceeded, "expect_valid": false, "reason": "lifetime_exceeded" },
            { "name": "invalid_time_order_nbf_before_iat", "jwks": "primary", "token": invalid_time_order_nbf_before_iat, "expect_valid": false, "reason": "invalid_timestamps" },
            { "name": "invalid_time_order_exp_le_nbf", "jwks": "primary", "token": invalid_time_order_exp_le_nbf, "expect_valid": false, "reason": "invalid_timestamps" },
            { "name": "invalid_float_exp", "jwks": "primary", "token": invalid_float_exp, "expect_valid": false, "reason": "invalid_claim" },
            { "name": "invalid_wrong_issuer", "jwks": "primary", "token": invalid_wrong_issuer, "expect_valid": false, "reason": "issuer_mismatch" },
            { "name": "invalid_wrong_audience", "jwks": "primary", "token": invalid_wrong_audience, "expect_valid": false, "reason": "audience_mismatch" },
            { "name": "invalid_multi_audience_disallowed", "jwks": "primary", "token": invalid_multi_audience_disallowed, "expect_valid": false, "reason": "audience_mismatch" },
            { "name": "invalid_wrong_typ_jwt", "jwks": "primary", "token": invalid_wrong_typ_jwt, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_missing_typ", "jwks": "primary", "token": invalid_missing_typ, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_wrong_alg_none", "jwks": "primary", "token": invalid_wrong_alg_none, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_wrong_alg_ed25519", "jwks": "primary", "token": invalid_wrong_alg_ed25519, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_duplicate_header_json_key", "jwks": "primary", "token": invalid_duplicate_header_json_key, "expect_valid": false, "reason": "duplicate_json_key" },
            { "name": "invalid_duplicate_payload_json_key", "jwks": "primary", "token": invalid_duplicate_payload_json_key, "expect_valid": false, "reason": "duplicate_json_key" },
            { "name": "invalid_jwk_header_injection", "jwks": "primary", "token": invalid_jwk_header_injection, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_jku_header_injection", "jwks": "primary", "token": invalid_jku_header_injection, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_x5u_header_injection", "jwks": "primary", "token": invalid_x5u_header_injection, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_x5c_header_injection", "jwks": "primary", "token": invalid_x5c_header_injection, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_crit_header", "jwks": "primary", "token": invalid_crit_header, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_b64_false_header", "jwks": "primary", "token": invalid_b64_false_header, "expect_valid": false, "reason": "invalid_header" },
            { "name": "invalid_unknown_kid", "jwks": "primary", "token": invalid_unknown_kid, "expect_valid": false, "reason": "unknown_kid" },
            { "name": "invalid_rotated_k2_against_primary_jwks", "jwks": "primary", "token": valid_rotated_k2, "expect_valid": false, "reason": "unknown_kid" },
            { "name": "invalid_tampered_signature", "jwks": "primary", "token": invalid_tampered_signature, "expect_valid": false, "reason": "invalid_signature" },
            { "name": "invalid_malformed_base64url_padding", "jwks": "primary", "token": invalid_malformed_base64url_padding, "expect_valid": false, "reason": "invalid_base64url" },
            { "name": "invalid_malformed_base64url_non_canonical", "jwks": "primary", "token": invalid_malformed_base64url_non_canonical, "expect_valid": false, "reason": "invalid_base64url" },
            { "name": "invalid_two_segments_truncated", "jwks": "primary", "token": invalid_two_segments_truncated, "expect_valid": false, "reason": "malformed_structure" },
            { "name": "invalid_four_segments", "jwks": "primary", "token": invalid_four_segments, "expect_valid": false, "reason": "malformed_structure" },
            { "name": "invalid_oversized_token", "jwks": "primary", "token": invalid_oversized_token, "expect_valid": false, "reason": "token_size_out_of_bounds" },
            { "name": "invalid_id_token_substitution_nonce", "jwks": "primary", "token": invalid_id_token_substitution_nonce, "expect_valid": false, "reason": "invalid_claim" },
            { "name": "invalid_missing_client_id", "jwks": "primary", "token": invalid_missing_client_id, "expect_valid": false, "reason": "invalid_claim" },
            { "name": "invalid_both_scope_and_scopes", "jwks": "primary", "token": invalid_both_scope_and_scopes, "expect_valid": false, "reason": "invalid_claim" }
        ]
    })
}

fn main() {
    let k1 = SigningKey::from_bytes(&SEED_K1);
    let k2 = SigningKey::from_bytes(&SEED_K2);
    let untrusted = SigningKey::from_bytes(&SEED_UNTRUSTED);

    let args: Vec<String> = std::env::args().collect();
    if args.len() == 3 && args[1] == "--live" {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .expect("system clock")
            .as_secs() as i64;
        let doc = build_tokens_doc(now, true, &k1, &k2, &untrusted);
        let out_path = PathBuf::from(&args[2]);
        let pretty = serde_json::to_string_pretty(&doc).expect("serialize live vectors");
        fs::write(&out_path, format!("{pretty}\n")).expect("write live vectors");
        return;
    }

    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let vectors_dir = manifest_dir
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("vectors")
        .join("v1");
    fs::create_dir_all(&vectors_dir).expect("create vectors/v1");

    let synthetic_keys = json!({
        "warning": "SYNTHETIC NON-SECRET TEST SEEDS FOR PUBLIC CONFORMANCE VECTORS ONLY",
        "keys": [
            {
                "kid": "k1",
                "seed_b64url": URL_SAFE_NO_PAD.encode(SEED_K1),
                "public_x_b64url": URL_SAFE_NO_PAD.encode(k1.verifying_key().as_bytes())
            },
            {
                "kid": "k2",
                "seed_b64url": URL_SAFE_NO_PAD.encode(SEED_K2),
                "public_x_b64url": URL_SAFE_NO_PAD.encode(k2.verifying_key().as_bytes())
            },
            {
                "kid": "k-unknown",
                "seed_b64url": URL_SAFE_NO_PAD.encode(SEED_UNTRUSTED),
                "public_x_b64url": URL_SAFE_NO_PAD.encode(untrusted.verifying_key().as_bytes())
            }
        ]
    });

    let jwks_primary = json!({
        "generation": 1,
        "keys": [jwk_public("k1", &k1)]
    });

    let jwks_rotated = json!({
        "generation": 2,
        "keys": [jwk_public("k1", &k1), jwk_public("k2", &k2)]
    });

    let x1 = URL_SAFE_NO_PAD.encode(k1.verifying_key().as_bytes());
    let mut weak_pt = [0u8; 32];
    weak_pt[0] = 1;
    let weak_x = URL_SAFE_NO_PAD.encode(weak_pt);

    let jwks_invalid = json!({
        "cases": [
            { "name": "empty_keys", "raw_json": r#"{"keys":[]}"# },
            { "name": "duplicate_kid", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x1}"}},{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x1}"}}]}}"#) },
            { "name": "private_d_field", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x1}","d":"{x1}"}}]}}"#) },
            { "name": "weak_small_order_point", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"w1","x":"{weak_x}"}}]}}"#) },
            { "name": "wrong_crv_ed448", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed448","kid":"k1","x":"{x1}"}}]}}"#) },
            { "name": "wrong_kty_rsa", "raw_json": format!(r#"{{"keys":[{{"kty":"RSA","crv":"Ed25519","kid":"k1","x":"{x1}"}}]}}"#) },
            { "name": "wrong_alg_rs256", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","alg":"RS256","x":"{x1}"}}]}}"#) },
            { "name": "wrong_use_enc", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","use":"enc","x":"{x1}"}}]}}"#) },
            { "name": "wrong_key_ops_sign", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","key_ops":["sign"],"x":"{x1}"}}]}}"#) },
            { "name": "duplicate_json_key", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","kid":"k2","x":"{x1}"}}]}}"#) },
            { "name": "non_canonical_x_padding", "raw_json": format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x1}="}}]}}"#) },
            { "name": "wrong_x_length", "raw_json": r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"AAAA"}]}"# }
        ]
    });

    let tokens = build_tokens_doc(REFERENCE_TIME_UNIX, false, &k1, &k2, &untrusted);

    for (name, doc) in [
        ("synthetic_test_keys.json", synthetic_keys),
        ("jwks_primary.json", jwks_primary),
        ("jwks_rotated.json", jwks_rotated),
        ("jwks_invalid.json", jwks_invalid),
        ("tokens.json", tokens),
    ] {
        let pretty = serde_json::to_string_pretty(&doc).expect("serialize");
        fs::write(vectors_dir.join(name), format!("{pretty}\n")).expect("write vector file");
    }
}
