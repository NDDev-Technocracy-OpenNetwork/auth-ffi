use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::{SystemTime, UNIX_EPOCH};

use aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nddev_auth_verify::{
    NDDEV_AUTH_REASON_CNF_INVALID, NDDEV_AUTH_REASON_SIGNATURE,
    NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL, NDDEV_AUTH_STATUS_INVALID_ARGUMENT,
    NDDEV_AUTH_STATUS_INVALID_HANDLE, NDDEV_AUTH_STATUS_INVALID_TOKEN, NDDEV_AUTH_STATUS_OK,
    NDDEV_AUTH_V1_ABI_VERSION, NDDEV_AUTH_V1_MAX_OUTPUT_BYTES, nddev_auth_v1_abi_version,
    nddev_auth_v1_close, nddev_auth_v1_open, nddev_auth_v1_refresh, nddev_auth_v1_verify,
    nddev_auth_v1_verify_with_reason,
};
use serde_json::{Value, json};

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "https://api.example.test";
const TENANT: &str = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01";

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("system clock")
        .as_secs() as i64
}

fn sign_token(kid: &str, sk: &Ed25519KeyPair, payload: &Value) -> String {
    let hdr = format!(r#"{{"typ":"at+jwt","alg":"EdDSA","kid":"{kid}"}}"#);
    let h = URL_SAFE_NO_PAD.encode(hdr.as_bytes());
    let p = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let input = format!("{h}.{p}");
    let sig = sk.sign(input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{input}.{s}")
}

fn sign_pqdsa_token(alg: &str, kid: &str, sk: &PqdsaKeyPair, payload: &Value) -> String {
    let hdr = format!(r#"{{"typ":"at+jwt","alg":"{alg}","kid":"{kid}"}}"#);
    let h = URL_SAFE_NO_PAD.encode(hdr.as_bytes());
    let p = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let input = format!("{h}.{p}");
    let mut sig = vec![0u8; sk.algorithm().signature_len()];
    let len = sk.sign(input.as_bytes(), &mut sig).expect("pqdsa sign");
    sig.truncate(len);
    let s = URL_SAFE_NO_PAD.encode(&sig);
    format!("{input}.{s}")
}

fn static_policy_json(kid: &str, sk: &Ed25519KeyPair) -> Vec<u8> {
    let x = URL_SAFE_NO_PAD.encode(sk.public_key().as_ref());
    serde_json::to_vec(&json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "allowed_principal_kinds": ["service"],
        "clock_skew_secs": 30,
        "max_token_lifetime_secs": 3600,
        "static_jwks": {
            "generation": 1,
            "keys": [{
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA",
                "key_ops": ["verify"],
                "x": x
            }]
        }
    }))
    .expect("serialize policy")
}

#[test]
fn abi_version_and_invalid_arguments() {
    assert_eq!(nddev_auth_v1_abi_version(), NDDEV_AUTH_V1_ABI_VERSION);
    assert_eq!(nddev_auth_v1_abi_version(), 0x0001_0002);

    let mut handle: u64 = 99;
    unsafe {
        assert_eq!(
            nddev_auth_v1_open(ptr::null(), 10, &raw mut handle),
            NDDEV_AUTH_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(handle, 0);

        assert_eq!(
            nddev_auth_v1_open(b"{}".as_ptr(), 0, &raw mut handle),
            NDDEV_AUTH_STATUS_INVALID_ARGUMENT
        );
        assert_eq!(
            nddev_auth_v1_open(b"{}".as_ptr(), 2, ptr::null_mut()),
            NDDEV_AUTH_STATUS_INVALID_ARGUMENT
        );
    }

    assert_eq!(nddev_auth_v1_close(0), NDDEV_AUTH_STATUS_INVALID_HANDLE);
    assert_eq!(nddev_auth_v1_refresh(0), NDDEV_AUTH_STATUS_INVALID_HANDLE);
}

#[test]
#[allow(clippy::too_many_lines)]
fn size_query_short_buffer_zero_partial_and_handle_generation_safety() {
    let sk = Ed25519KeyPair::from_seed_unchecked(&[0x42u8; 32]).expect("ed25519 seed");
    let policy = static_policy_json("k1", &sk);

    let mut h1: u64 = 0;
    let status = unsafe { nddev_auth_v1_open(policy.as_ptr(), policy.len(), &raw mut h1) };
    assert_eq!(status, NDDEV_AUTH_STATUS_OK);
    assert_ne!(h1, 0);
    assert_eq!(nddev_auth_v1_refresh(h1), NDDEV_AUTH_STATUS_OK);

    let now = now_unix();
    let jwt = sign_token(
        "k1",
        &sk,
        &json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "service:cli-1",
            "client_id": "cli-1",
            "token_use": "access",
            "principal_kind": "service",
            "jti": "jti-42",
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 600,
            "tenant_id": TENANT,
            "scopes": ["read", "write"]
        }),
    );

    // 1. Size query (out == NULL && capacity == 0)
    let mut written: usize = 9999;
    let st = unsafe {
        nddev_auth_v1_verify(
            h1,
            jwt.as_ptr(),
            jwt.len(),
            ptr::null_mut(),
            0,
            &raw mut written,
        )
    };
    assert_eq!(st, NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL);
    assert!(written > 0 && written <= NDDEV_AUTH_V1_MAX_OUTPUT_BYTES);
    let required = written;

    // 2. Short buffer must return BUFFER_TOO_SMALL, report exact required size, and write ZERO bytes.
    let mut short_buf = vec![0xAAu8; required - 1];
    let mut short_written: usize = 0;
    let st = unsafe {
        nddev_auth_v1_verify(
            h1,
            jwt.as_ptr(),
            jwt.len(),
            short_buf.as_mut_ptr(),
            short_buf.len(),
            &raw mut short_written,
        )
    };
    assert_eq!(st, NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL);
    assert_eq!(short_written, required);
    assert!(
        short_buf.iter().all(|b| *b == 0xAA),
        "short buffer must never contain partial data"
    );

    // 3. Exact buffer succeeds and produces valid UTF-8 JSON without NUL.
    let mut out_buf = vec![0u8; required];
    let mut out_written: usize = 0;
    let st = unsafe {
        nddev_auth_v1_verify(
            h1,
            jwt.as_ptr(),
            jwt.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &raw mut out_written,
        )
    };
    assert_eq!(st, NDDEV_AUTH_STATUS_OK);
    assert_eq!(out_written, required);
    assert!(!out_buf.contains(&0));
    let claims: Value = serde_json::from_slice(&out_buf).expect("valid claims JSON");
    assert_eq!(claims["schema_version"], 3);
    assert_eq!(claims["sub"], "service:cli-1");
    assert_eq!(claims["tenant_id"], TENANT);
    assert_eq!(claims["principal_kind"], "service");
    assert_eq!(claims["scopes"], json!(["read", "write"]));

    // 4. Error zeroes *written
    let mut err_written: usize = 777;
    let st = unsafe {
        nddev_auth_v1_verify(
            h1,
            b"not.a.jwt".as_ptr(),
            9,
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &raw mut err_written,
        )
    };
    assert_eq!(st, NDDEV_AUTH_STATUS_INVALID_TOKEN);
    assert_eq!(err_written, 0);

    // 5. Overlapping jwt/out buffer rejected
    let mut shared = jwt.as_bytes().to_vec();
    shared.resize(required + 64, 0);
    let mut ov_written: usize = 123;
    let st = unsafe {
        nddev_auth_v1_verify(
            h1,
            shared.as_ptr(),
            jwt.len(),
            shared.as_mut_ptr(),
            shared.len(),
            &raw mut ov_written,
        )
    };
    assert_eq!(st, NDDEV_AUTH_STATUS_INVALID_ARGUMENT);
    assert_eq!(ov_written, 0);

    // 6. Close handle; repeated close and stale handle reuse must fail
    assert_eq!(nddev_auth_v1_close(h1), NDDEV_AUTH_STATUS_OK);
    assert_eq!(nddev_auth_v1_close(h1), NDDEV_AUTH_STATUS_INVALID_HANDLE);

    let mut h2: u64 = 0;
    assert_eq!(
        unsafe { nddev_auth_v1_open(policy.as_ptr(), policy.len(), &raw mut h2) },
        NDDEV_AUTH_STATUS_OK
    );
    assert_ne!(h1, h2, "generation-tagged handle must never be reused");

    // Stale h1 must fail even while h2 occupies the recycled slot
    let mut stale_written: usize = 55;
    let st = unsafe {
        nddev_auth_v1_verify(
            h1,
            jwt.as_ptr(),
            jwt.len(),
            out_buf.as_mut_ptr(),
            out_buf.len(),
            &raw mut stale_written,
        )
    };
    assert_eq!(st, NDDEV_AUTH_STATUS_INVALID_HANDLE);
    assert_eq!(stale_written, 0);

    assert_eq!(nddev_auth_v1_close(h2), NDDEV_AUTH_STATUS_OK);
}

#[test]
fn concurrent_verify_and_close_is_memory_and_race_safe() {
    let sk = Ed25519KeyPair::from_seed_unchecked(&[0x77u8; 32]).expect("ed25519 seed");
    let policy = static_policy_json("k1", &sk);
    let now = now_unix();
    let jwt = Arc::new(sign_token(
        "k1",
        &sk,
        &json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "service:cli-conc",
            "client_id": "cli-conc",
            "token_use": "access",
            "principal_kind": "service",
            "tenant_id": TENANT,
            "scopes": [],
            "jti": "jti-conc",
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 600
        }),
    ));

    let mut handle: u64 = 0;
    assert_eq!(
        unsafe { nddev_auth_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) },
        NDDEV_AUTH_STATUS_OK
    );

    let mut workers = Vec::new();
    for _ in 0..8 {
        let token = Arc::clone(&jwt);
        workers.push(thread::spawn(move || {
            let mut buf = [0u8; 2048];
            let mut ok_count = 0usize;
            for _ in 0..300 {
                let mut written = 0usize;
                let st = unsafe {
                    nddev_auth_v1_verify(
                        handle,
                        token.as_ptr(),
                        token.len(),
                        buf.as_mut_ptr(),
                        buf.len(),
                        &raw mut written,
                    )
                };
                match st {
                    NDDEV_AUTH_STATUS_OK => {
                        assert!(written > 0);
                        ok_count += 1;
                    }
                    NDDEV_AUTH_STATUS_INVALID_HANDLE => {
                        assert_eq!(written, 0);
                        break;
                    }
                    other => panic!("unexpected status during concurrent verify/close: {other}"),
                }
            }
            ok_count
        }));
    }

    thread::sleep(std::time::Duration::from_millis(5));
    assert_eq!(nddev_auth_v1_close(handle), NDDEV_AUTH_STATUS_OK);

    for w in workers {
        let _ = w.join().expect("worker thread must not panic");
    }
}

fn verify_with_reason(handle: u64, token: &str) -> (i32, i32, Vec<u8>) {
    let mut out = vec![0u8; NDDEV_AUTH_V1_MAX_OUTPUT_BYTES];
    let mut written = 99usize;
    let mut reason = -1i32;
    let st = unsafe {
        nddev_auth_v1_verify_with_reason(
            handle,
            token.as_ptr(),
            token.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut written,
            &raw mut reason,
        )
    };
    out.truncate(written);
    (st, reason, out)
}

#[test]
fn mldsa_44_and_65_with_cnf_jkt_and_algorithm_confusion_through_ffi() {
    let ed = Ed25519KeyPair::from_seed_unchecked(&[0x11u8; 32]).expect("ed25519");
    let ml44 = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &[0x22u8; 32]).expect("mldsa44");
    let ml65 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x33u8; 32]).expect("mldsa65");
    let jkt = URL_SAFE_NO_PAD.encode([0xabu8; 32]);

    let policy = serde_json::to_vec(&json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "allowed_principal_kinds": ["service"],
        "static_jwks": {
            "generation": 1,
            "keys": [
                {"kty": "OKP", "crv": "Ed25519", "kid": "ed-1", "alg": "EdDSA", "use": "sig", "key_ops": ["verify"], "x": URL_SAFE_NO_PAD.encode(ed.public_key().as_ref())},
                {"kty": "AKP", "kid": "ml44-1", "alg": "ML-DSA-44", "use": "sig", "key_ops": ["verify"], "pub": URL_SAFE_NO_PAD.encode(ml44.public_key().as_ref())},
                {"kty": "AKP", "kid": "ml65-1", "alg": "ML-DSA-65", "use": "sig", "key_ops": ["verify"], "pub": URL_SAFE_NO_PAD.encode(ml65.public_key().as_ref())}
            ]
        }
    }))
    .expect("policy");

    let mut handle: u64 = 0;
    assert_eq!(
        unsafe { nddev_auth_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) },
        NDDEV_AUTH_STATUS_OK
    );

    let now = now_unix();
    let payload = json!({
        "iss": ISSUER, "aud": AUDIENCE, "sub": "service:pqc-worker", "client_id": "pqc-worker",
        "token_use": "access", "principal_kind": "service", "tenant_id": TENANT,
        "scopes": ["read"], "jti": "jti-pqc", "iat": now - 5, "nbf": now - 5, "exp": now + 600,
        "cnf": { "jkt": jkt }
    });

    for (expected_kid, token) in [
        ("ed-1", sign_token("ed-1", &ed, &payload)),
        ("ml44-1", sign_pqdsa_token("ML-DSA-44", "ml44-1", &ml44, &payload)),
        ("ml65-1", sign_pqdsa_token("ML-DSA-65", "ml65-1", &ml65, &payload)),
    ] {
        let (st, reason, out) = verify_with_reason(handle, &token);
        assert_eq!((st, reason), (NDDEV_AUTH_STATUS_OK, 0), "{expected_kid}");
        let parsed: Value = serde_json::from_slice(&out).expect("answer json");
        assert_eq!(parsed["schema_version"], 3);
        assert_eq!(parsed["kid"], expected_kid);
        assert_eq!(parsed["cnf_jkt"], jkt);
    }

    // Algorithm confusion: ML-DSA-44 key signed with header alg ML-DSA-65 must fail with SIGNATURE.
    let confused = sign_pqdsa_token("ML-DSA-65", "ml44-1", &ml44, &payload);
    let (st, reason, out) = verify_with_reason(handle, &confused);
    assert_eq!((st, reason, out.len()), (NDDEV_AUTH_STATUS_INVALID_TOKEN, NDDEV_AUTH_REASON_SIGNATURE, 0));

    // Invalid cnf (extra unknown field) must fail with CNF_INVALID.
    let mut bad_payload = payload;
    bad_payload["cnf"] = json!({"jkt": jkt, "extra": "nope"});
    let bad_cnf = sign_pqdsa_token("ML-DSA-44", "ml44-1", &ml44, &bad_payload);
    let (st, reason, out) = verify_with_reason(handle, &bad_cnf);
    assert_eq!((st, reason, out.len()), (NDDEV_AUTH_STATUS_INVALID_TOKEN, NDDEV_AUTH_REASON_CNF_INVALID, 0));

    assert_eq!(nddev_auth_v1_close(handle), NDDEV_AUTH_STATUS_OK);
}
