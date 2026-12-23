//! Contract v3 tests for `TokenVerifier` that run with or without the `axum` feature.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpListener as StdTcpListener;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use nddev_auth_verifier::{
    AccessPolicy, Algorithm, KeySet, KeysUnavailable, PrincipalKind, Reason, SetupError,
    TokenVerifier, VerifyError,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::{NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, StreamOwned};
use serde::Deserialize;
use serde_json::Value;

const JWKS: &str = include_str!("../../../vectors/jwks.json");
const JWKS_CASES: &str = include_str!("../../../vectors/jwks-cases.json");
const TOKENS: &str = include_str!("../../../vectors/tokens.json");

#[derive(Deserialize)]
struct Vectors {
    now: i64,
    policies: BTreeMap<String, Policy>,
    tokens: Vec<Case>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    issuer: String,
    audience: String,
    allowed_principal_kinds: Vec<String>,
    required_tenant_id: Option<String>,
    required_place_id: Option<String>,
    clock_skew_secs: i64,
    max_token_lifetime_secs: i64,
}

#[derive(Deserialize)]
struct Case {
    name: String,
    policy: String,
    token: String,
    claims: Option<Value>,
    reason: Option<String>,
}

impl Vectors {
    fn read() -> Self {
        serde_json::from_str(TOKENS).unwrap()
    }

    fn policy(&self, name: &str) -> AccessPolicy {
        let policy = &self.policies[name];
        let kinds: Vec<PrincipalKind> = policy
            .allowed_principal_kinds
            .iter()
            .map(|name| PrincipalKind::from_name(name).unwrap())
            .collect();
        let mut rules = AccessPolicy::new(&policy.issuer, &policy.audience, &kinds)
            .and_then(|rules| rules.clock_skew_secs(policy.clock_skew_secs))
            .and_then(|rules| rules.max_lifetime_secs(policy.max_token_lifetime_secs))
            .unwrap();
        if let Some(tenant) = &policy.required_tenant_id {
            rules = rules.require_tenant(tenant).unwrap();
        }
        if let Some(place) = &policy.required_place_id {
            rules = rules.require_place(place).unwrap();
        }
        rules
    }

    fn token(&self, name: &str) -> &str {
        &self
            .tokens
            .iter()
            .find(|case| case.name == name)
            .unwrap_or_else(|| panic!("missing vector {name}"))
            .token
    }

    fn verifier(&self) -> TokenVerifier {
        let keys = KeySet::from_json(JWKS.as_bytes()).unwrap();
        let now = self.now;
        TokenVerifier::with_key_set(self.policy("default"), keys).with_clock(move || now)
    }
}

#[tokio::test]
async fn every_token_of_the_shared_set_matches_v3_vectors() {
    let vectors = Vectors::read();
    assert!(!vectors.tokens.is_empty());
    let keys = KeySet::from_json(JWKS.as_bytes()).unwrap();
    let now = vectors.now;
    let verifiers: BTreeMap<String, TokenVerifier> = vectors
        .policies
        .keys()
        .map(|name| {
            let verifier = TokenVerifier::with_key_set(vectors.policy(name), keys.clone())
                .with_clock(move || now);
            (name.clone(), verifier)
        })
        .collect();

    for case in &vectors.tokens {
        let answer = verifiers[&case.policy].verify(&case.token).await;
        match (answer, &case.claims, &case.reason) {
            (Ok(caller), Some(expected), None) => {
                let caller = serde_json::to_value(caller).unwrap();
                assert_eq!(&caller, expected, "{}", case.name);
            }
            (Err(VerifyError::Refused(refused)), None, Some(expected)) => {
                assert_eq!(refused.reason().as_str(), expected, "{}", case.name);
            }
            (answer, ..) => panic!("{}: {answer:?}", case.name),
        }
    }
}

#[test]
fn v3_removed_guest_and_kiosk_principal_kinds() {
    assert_eq!(
        PrincipalKind::ALL,
        [PrincipalKind::Interactive, PrincipalKind::Service]
    );
    assert_eq!(PrincipalKind::from_name("guest"), None);
    assert_eq!(PrincipalKind::from_name("kiosk"), None);
    assert_eq!(
        PrincipalKind::from_name("interactive"),
        Some(PrincipalKind::Interactive)
    );
    assert_eq!(
        PrincipalKind::from_name("service"),
        Some(PrincipalKind::Service)
    );

    let keys = KeySet::from_json(JWKS.as_bytes()).unwrap();
    assert_eq!(
        keys.get("access-1").unwrap().algorithm(),
        Algorithm::Ed25519
    );
    assert_eq!(
        keys.get("mldsa44-1").unwrap().algorithm(),
        Algorithm::MlDsa44
    );
    assert_eq!(
        keys.get("mldsa65-1").unwrap().algorithm(),
        Algorithm::MlDsa65
    );
}

#[tokio::test]
async fn verify_accepts_mldsa44_mldsa65_and_cnf_jkt_while_verify_bearer_rejects_cnf_jkt() {
    let vectors = Vectors::read();
    let verifier = vectors.verifier();

    // Ed25519, ML-DSA-44, and ML-DSA-65 tokens without `cnf.jkt` pass both `verify` and `verify_bearer`.
    for (name, expected_kid, expected_kind) in [
        ("person", "access-1", PrincipalKind::Interactive),
        ("service", "access-1", PrincipalKind::Service),
        ("person_mldsa44", "mldsa44-1", PrincipalKind::Interactive),
        ("service_mldsa44", "mldsa44-1", PrincipalKind::Service),
        ("person_mldsa65", "mldsa65-1", PrincipalKind::Interactive),
        ("service_mldsa65", "mldsa65-1", PrincipalKind::Service),
    ] {
        let token = vectors.token(name);
        let direct = verifier.verify(token).await.unwrap();
        assert_eq!(direct.kid, expected_kid, "{name}");
        assert_eq!(direct.principal_kind, expected_kind, "{name}");
        assert_eq!(direct.cnf_jkt, None, "{name}");

        let bearer = verifier.verify_bearer(token).await.unwrap();
        assert_eq!(bearer, direct, "{name}");
    }

    // DPoP-bound tokens (`cnf.jkt` present) MUST be accepted by `verify` (returning `cnf_jkt`)
    // and REJECTED by `verify_bearer` with `VerifyError::DpopBound`.
    for name in [
        "person_with_cnf_jkt",
        "service_with_cnf_jkt",
        "person_mldsa44_with_cnf_jkt",
        "person_mldsa65_with_cnf_jkt",
    ] {
        let token = vectors.token(name);
        let claims = verifier.verify(token).await.unwrap();
        assert_eq!(
            claims.cnf_jkt.as_deref(),
            Some("0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"),
            "{name}"
        );

        let bearer_res = verifier.verify_bearer(token).await;
        assert_eq!(
            bearer_res,
            Err(VerifyError::DpopBound),
            "{name} must be rejected by verify_bearer"
        );
    }

    // Removed principal kinds are rejected with `principal_kind_unknown`.
    for name in ["principal_kind_is_guest", "principal_kind_is_kiosk"] {
        let token = vectors.token(name);
        let Err(VerifyError::Refused(refused)) = verifier.verify_bearer(token).await else {
            panic!("{name}: expected Refused");
        };
        assert_eq!(refused.reason(), Reason::PrincipalKindUnknown, "{name}");
    }

    // Without keys, `verify_bearer` reports `KeysUnavailable` before inspecting the token.
    let unavailable =
        TokenVerifier::with_key_finder(vectors.policy("default"), |_| Err(KeysUnavailable));
    assert_eq!(
        unavailable
            .verify_bearer(vectors.token("person_with_cnf_jkt"))
            .await,
        Err(VerifyError::KeysUnavailable(KeysUnavailable))
    );
}

#[derive(Deserialize)]
struct KeySetVectors {
    key_sets: Vec<KeySetCase>,
    replacements: Vec<ReplacementCase>,
}

#[derive(Deserialize)]
struct KeySetCase {
    name: String,
    jwks: String,
    accept: bool,
    kids: Option<Vec<String>>,
    reason: Option<String>,
}

#[derive(Deserialize)]
struct ReplacementCase {
    name: String,
    current: String,
    next: String,
    accept: bool,
}

#[test]
fn every_key_set_and_replacement_matches_the_shared_vectors() {
    let cases: KeySetVectors = serde_json::from_str(JWKS_CASES).unwrap();
    assert!(!cases.key_sets.is_empty());

    for case in &cases.key_sets {
        let answer = KeySet::from_json(case.jwks.as_bytes());
        match (answer, case.accept, &case.kids, &case.reason) {
            (Ok(set), true, Some(expected_kids), None) => {
                for kid in expected_kids {
                    assert!(set.get(kid).is_some(), "{}: missing {kid}", case.name);
                }
            }
            (Err(refused), false, None, Some(expected)) => {
                assert_eq!(refused.reason().as_str(), expected, "{}", case.name);
            }
            (answer, ..) => panic!("{}: {answer:?}", case.name),
        }
    }

    assert!(!cases.replacements.is_empty());
    for case in &cases.replacements {
        let current = KeySet::from_json(case.current.as_bytes()).unwrap();
        let next = KeySet::from_json(case.next.as_bytes()).unwrap();
        assert_eq!(
            current.may_be_replaced_by(&next),
            case.accept,
            "{}",
            case.name
        );
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn custom_ca_pem_and_ca_file_enforce_tls13_x25519mlkem768_and_verify_mixed_jwks() {
    let vectors = Vectors::read();

    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();

    let leaf_key = KeyPair::generate().unwrap();
    let leaf_cert = CertificateParams::new(vec!["localhost".to_owned()])
        .unwrap()
        .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
        .unwrap();

    let cert_der = CertificateDer::from_pem_slice(leaf_cert.pem().as_bytes()).unwrap();
    let key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();

    let spawn_jwks = |versions: &[&'static rustls::SupportedProtocolVersion], body: String| {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
                .unwrap(),
        );
        let listener = StdTcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let negotiated = Arc::new(Mutex::new(None));
        let negotiated_out = Arc::clone(&negotiated);

        std::thread::spawn(move || {
            if let Ok((tcp, _)) = listener.accept() {
                let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                let conn = ServerConnection::new(server_cfg).unwrap();
                let mut tls = StreamOwned::new(conn, tcp);
                let mut req = [0u8; 2048];
                if tls.read(&mut req).is_ok() {
                    if let Some(proto) = tls.conn.protocol_version() {
                        let kx = tls
                            .conn
                            .negotiated_key_exchange_group()
                            .map(rustls::crypto::SupportedKxGroup::name);
                        *negotiated.lock().unwrap() = Some((proto, kx));
                    }
                    let wire = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        body.len(),
                        body
                    );
                    let _ = tls.write_all(wire.as_bytes());
                    let _ = tls.flush();
                }
            }
        });
        (port, negotiated_out)
    };

    // TLS 1.3 + custom CA PEM via `with_ca_pem` loads mixed Ed25519 + ML-DSA-44 + ML-DSA-65 JWKS.
    let (port_13, negotiated_13) = spawn_jwks(&[&rustls::version::TLS13], JWKS.to_owned());
    let now = vectors.now;
    let verifier = TokenVerifier::with_ca_pem(
        &format!("https://localhost:{port_13}/.well-known/jwks.json"),
        vectors.policy("default"),
        ca_pem.as_bytes(),
    )
    .unwrap()
    .with_clock(move || now);

    assert_eq!(
        verifier
            .verify_bearer(vectors.token("person"))
            .await
            .unwrap()
            .kid,
        "access-1"
    );
    assert_eq!(
        verifier
            .verify_bearer(vectors.token("person_mldsa44"))
            .await
            .unwrap()
            .kid,
        "mldsa44-1"
    );
    assert_eq!(
        verifier
            .verify_bearer(vectors.token("person_mldsa65"))
            .await
            .unwrap()
            .kid,
        "mldsa65-1"
    );
    assert_eq!(
        verifier
            .verify_bearer(vectors.token("person_mldsa65_with_cnf_jkt"))
            .await,
        Err(VerifyError::DpopBound)
    );
    assert_eq!(
        *negotiated_13.lock().unwrap(),
        Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)))
    );

    // TLS 1.3 + custom CA file via `with_ca_file`.
    let tmp_ca =
        std::env::temp_dir().join(format!("nddev-auth-verifier-ca-{}.pem", std::process::id()));
    std::fs::write(&tmp_ca, &ca_pem).unwrap();
    let (port_file, _) = spawn_jwks(&[&rustls::version::TLS13], JWKS.to_owned());
    let file_verifier = TokenVerifier::with_ca_file(
        &format!("https://localhost:{port_file}/.well-known/jwks.json"),
        vectors.policy("default"),
        &tmp_ca,
    )
    .unwrap()
    .with_clock(move || now);
    let _ = std::fs::remove_file(&tmp_ca);
    assert_eq!(
        file_verifier
            .verify_bearer(vectors.token("service_mldsa65"))
            .await
            .unwrap()
            .kid,
        "mldsa65-1"
    );

    // Missing CA file returns `SetupError::TlsCa`.
    assert!(matches!(
        TokenVerifier::with_ca_file(
            "https://localhost:8443/jwks.json",
            vectors.policy("default"),
            tmp_ca,
        ),
        Err(SetupError::TlsCa(_))
    ));

    // TLS 1.2-only server is rejected and surfaces as `KeysUnavailable`.
    let (port_12, negotiated_12) = spawn_jwks(&[&rustls::version::TLS12], JWKS.to_owned());
    let tls12_verifier = TokenVerifier::with_ca_pem(
        &format!("https://localhost:{port_12}/.well-known/jwks.json"),
        vectors.policy("default"),
        ca_pem.as_bytes(),
    )
    .unwrap()
    .with_clock(move || now);
    assert_eq!(
        tls12_verifier.verify_bearer(vectors.token("person")).await,
        Err(VerifyError::KeysUnavailable(KeysUnavailable))
    );
    assert!(negotiated_12.lock().unwrap().is_none());
}
