use std::fs;
use std::path::PathBuf;

use nddev_auth_verifier_core::{Jwks, Policy, VerifyError, verify_jwt};
use serde_json::Value;

fn vectors_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .join("vectors")
        .join("v1")
}

#[test]
fn all_invalid_jwks_vectors_are_rejected() {
    let dir = vectors_dir();
    let raw = fs::read_to_string(dir.join("jwks_invalid.json")).expect("read jwks_invalid.json");
    let doc: Value = serde_json::from_str(&raw).expect("parse wrapper");
    let cases = doc["cases"].as_array().expect("cases array");
    assert!(cases.len() >= 12);

    for case in cases {
        let name = case["name"].as_str().expect("case name");
        let jwks_raw = case["raw_json"].as_str().expect("raw_json");
        let res = Jwks::from_json_bytes(jwks_raw.as_bytes(), 262_144, 64);
        assert!(
            res.is_err(),
            "invalid JWKS vector `{name}` unexpectedly succeeded"
        );
    }
}

#[test]
fn valid_jwks_primary_and_rotated_monotonic_upgrade() {
    let dir = vectors_dir();
    let primary_bytes = fs::read(dir.join("jwks_primary.json")).expect("read primary");
    let rotated_bytes = fs::read(dir.join("jwks_rotated.json")).expect("read rotated");

    let primary = Jwks::from_json_bytes(&primary_bytes, 262_144, 64).expect("valid primary");
    let rotated = Jwks::from_json_bytes(&rotated_bytes, 262_144, 64).expect("valid rotated");

    assert_eq!(primary.len(), 1);
    assert_eq!(rotated.len(), 2);
    assert!(primary.check_monotonic_upgrade(&rotated).is_ok());
    assert!(rotated.check_monotonic_upgrade(&primary).is_err());
}

#[test]
fn all_v1_token_conformance_vectors_pass() {
    let dir = vectors_dir();
    let primary_bytes = fs::read(dir.join("jwks_primary.json")).expect("read primary");
    let rotated_bytes = fs::read(dir.join("jwks_rotated.json")).expect("read rotated");
    let primary_jwks = Jwks::from_json_bytes(&primary_bytes, 262_144, 64).expect("valid primary");
    let rotated_jwks = Jwks::from_json_bytes(&rotated_bytes, 262_144, 64).expect("valid rotated");

    let tokens_raw = fs::read_to_string(dir.join("tokens.json")).expect("read tokens.json");
    let doc: Value = serde_json::from_str(&tokens_raw).expect("parse tokens.json");

    let now_unix = doc["reference_time_unix"]
        .as_i64()
        .expect("reference_time_unix");
    let mut policy_obj = doc["policy"].clone();
    policy_obj["static_jwks"] = serde_json::from_slice(&primary_bytes).expect("primary json");
    let policy_bytes = serde_json::to_vec(&policy_obj).expect("serialize policy");
    let policy = Policy::from_json_bytes(&policy_bytes).expect("valid policy");

    let vectors = doc["vectors"].as_array().expect("vectors array");
    assert!(vectors.len() >= 38);

    let mut positive_count = 0usize;
    let mut negative_count = 0usize;

    for vec_case in vectors {
        let name = vec_case["name"].as_str().expect("name");
        let jwks = match vec_case["jwks"].as_str().expect("jwks") {
            "primary" => &primary_jwks,
            "rotated" => &rotated_jwks,
            other => panic!("unknown jwks selector {other}"),
        };
        let token = vec_case["token"].as_str().expect("token");
        let expect_valid = vec_case["expect_valid"].as_bool().expect("expect_valid");

        let result = verify_jwt(token.as_bytes(), jwks, &policy, now_unix);
        if expect_valid {
            positive_count += 1;
            let claims = result.unwrap_or_else(|e| {
                panic!("positive vector `{name}` unexpectedly failed with {e:?}")
            });
            assert_eq!(claims.schema_version, 1);
            assert_eq!(claims.sub, vec_case["expected_sub"].as_str().expect("sub"));
            assert_eq!(claims.kid, vec_case["expected_kid"].as_str().expect("kid"));
            let json = claims.to_json_bytes().expect("serialize verified claims");
            assert!(!json.contains(&0));
        } else {
            negative_count += 1;
            let err = result.unwrap_err();
            let reason = vec_case["reason"].as_str().expect("reason");
            match reason {
                "expired" => assert_eq!(err, VerifyError::Expired, "vector `{name}`"),
                "not_yet_valid" => assert_eq!(err, VerifyError::NotYetValid, "vector `{name}`"),
                "issued_in_future" => {
                    assert_eq!(err, VerifyError::IssuedInFuture, "vector `{name}`");
                }
                "lifetime_exceeded" => {
                    assert_eq!(err, VerifyError::LifetimeExceeded, "vector `{name}`");
                }
                "invalid_timestamps" => {
                    assert_eq!(err, VerifyError::InvalidTimestamps, "vector `{name}`");
                }
                "issuer_mismatch" => {
                    assert_eq!(err, VerifyError::IssuerMismatch, "vector `{name}`");
                }
                "audience_mismatch" => {
                    assert_eq!(err, VerifyError::AudienceMismatch, "vector `{name}`");
                }
                "unknown_kid" => assert_eq!(err, VerifyError::UnknownKeyId, "vector `{name}`"),
                "invalid_signature" => {
                    assert_eq!(err, VerifyError::InvalidSignature, "vector `{name}`");
                }
                "invalid_base64url" => {
                    assert_eq!(err, VerifyError::InvalidBase64Url, "vector `{name}`");
                }
                "malformed_structure" => {
                    assert_eq!(err, VerifyError::MalformedStructure, "vector `{name}`");
                }
                "token_size_out_of_bounds" => {
                    assert_eq!(err, VerifyError::TokenSizeOutOfBounds, "vector `{name}`");
                }
                "invalid_header" => {
                    assert!(
                        matches!(err, VerifyError::InvalidHeader(_)),
                        "vector `{name}` got {err:?}"
                    );
                }
                "invalid_claim" => {
                    assert!(
                        matches!(err, VerifyError::InvalidClaim(_)),
                        "vector `{name}` got {err:?}"
                    );
                }
                "duplicate_json_key" => {
                    assert!(
                        matches!(err, VerifyError::HeaderJson(_) | VerifyError::PayloadJson(_)),
                        "vector `{name}` got {err:?}"
                    );
                }
                other => panic!("unexpected reason `{other}` for `{name}`"),
            }
        }
    }

    assert!(positive_count >= 6);
    assert!(negative_count >= 30);
}
