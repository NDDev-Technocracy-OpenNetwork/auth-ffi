#![cfg(feature = "axum")]
//! A service that only wants to know who is calling. No database, no cache server, no auth server.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use axum::Router;
use axum::body::Body;
use axum::extract::FromRef;
use axum::http::{Request, StatusCode};
use axum::routing::get;
use http_body_util::BodyExt;
use nddev_auth_verifier::{
    AccessPolicy, KeySet, KeysUnavailable, LocalJwksPrincipal, PrincipalKind, TokenVerifier,
    VerifyError,
};
use serde::Deserialize;
use serde_json::Value;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::oneshot;
use tower::ServiceExt;

const JWKS: &str = include_str!("../../../vectors/jwks.json");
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

    fn verifier(&self) -> TokenVerifier {
        let keys = KeySet::from_json(JWKS.as_bytes()).unwrap();
        let now = self.now;
        TokenVerifier::with_key_set(self.policy("default"), keys).with_clock(move || now)
    }

    fn bearer(&self, name: &str) -> String {
        let case = self.tokens.iter().find(|case| case.name == name);
        format!("Bearer {}", case.unwrap().token)
    }
}

struct Published {
    address: String,
    loads: Arc<AtomicUsize>,
    stop: Option<oneshot::Sender<()>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Drop for Published {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// Publishes the keys on a dedicated thread so CPU-bound token verification in callers cannot
/// starve the key server, and waits until it answers before returning.
async fn publish() -> Published {
    let loads = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&loads);
    let (ready_tx, ready_rx) = oneshot::channel();
    let (stop_tx, stop_rx) = oneshot::channel();
    let thread = std::thread::spawn(move || {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        rt.block_on(async move {
            let keys = get(move || async move {
                counter.fetch_add(1, Ordering::Relaxed);
                JWKS
            });
            let app = Router::new()
                .route("/ready", get(|| async { "ok" }))
                .route("/.well-known/jwks.json", keys);
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let _ = ready_tx.send(address);
            tokio::select! {
                _ = axum::serve(listener, app) => {}
                _ = stop_rx => {}
            }
        });
    });
    let addr = ready_rx.await.unwrap();
    let mut probe = TcpStream::connect(addr).await.unwrap();
    probe
        .write_all(b"GET /ready HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut response = Vec::new();
    probe.read_to_end(&mut response).await.unwrap();
    assert!(
        response.starts_with(b"HTTP/1.1 200"),
        "key server not ready: {}",
        String::from_utf8_lossy(&response)
    );
    Published {
        address: format!("http://{addr}/.well-known/jwks.json"),
        loads,
        stop: Some(stop_tx),
        thread: Some(thread),
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_token_of_the_shared_set_gets_the_expected_answer_with_downloaded_keys() {
    let vectors = Arc::new(Vectors::read());
    assert!(!vectors.tokens.is_empty());
    let published = publish().await;
    let now = vectors.now;
    let verifiers: BTreeMap<String, TokenVerifier> = vectors
        .policies
        .keys()
        .map(|name| {
            let verifier = TokenVerifier::new(&published.address, vectors.policy(name)).unwrap();
            (name.clone(), verifier.with_clock(move || now))
        })
        .collect();
    let callers: Vec<_> = (0..8)
        .map(|_| {
            let (vectors, verifiers) = (Arc::clone(&vectors), verifiers.clone());
            tokio::spawn(async move {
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
                    // Cached verifiers finish synchronously without yielding; yield so spawned
                    // background key fetches for the other policies are never starved on 4 workers.
                    tokio::task::yield_now().await;
                }
            })
        })
        .collect();
    for caller in callers {
        caller.await.unwrap();
    }
    assert_eq!(published.loads.load(Ordering::Relaxed), verifiers.len());
}

fn whoami<S: Clone + Send + Sync + 'static>(state: S) -> Router
where
    TokenVerifier: FromRef<S>,
{
    let handler = |LocalJwksPrincipal { claims }: LocalJwksPrincipal| async move { claims.sub };
    Router::new()
        .route("/whoami", get(handler))
        .with_state(state)
}

async fn ask(app: &Router, headers: &[(&str, &str)]) -> (StatusCode, String) {
    let mut request = Request::get("/whoami");
    for (name, value) in headers {
        request = request.header(*name, *value);
    }
    let request = request.body(Body::empty()).unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, String::from_utf8(body.to_vec()).unwrap())
}

#[tokio::test]
async fn service_with_one_route_needs_only_the_verifier() {
    let vectors = Vectors::read();
    let app = whoami(vectors.verifier());

    for (name, expected_sub) in [
        ("person", "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"),
        ("person_mldsa44", "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"),
        ("person_mldsa65", "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"),
        ("service_mldsa44", "service:worker"),
        ("service_mldsa65", "service:worker"),
    ] {
        let (status, body) = ask(&app, &[("authorization", &vectors.bearer(name))]).await;
        assert_eq!(status, StatusCode::OK, "{name}: {body}");
        assert_eq!(body, expected_sub, "{name}");
    }

    // The sender does not learn why.
    for name in [
        "signed_by_stranger",
        "order_time_before_policy",
        "principal_kind_is_guest",
        "principal_kind_is_kiosk",
    ] {
        let (status, body) = ask(&app, &[("authorization", &vectors.bearer(name))]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}");
        assert_eq!(
            body,
            r#"{"error":"invalid_token","message":"invalid token"}"#
        );
    }
    let (status, _) = ask(&app, &[]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    let (status, _) = ask(&app, &[("authorization", "Basic YTpi")]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn local_jwks_principal_rejects_dpop_bound_tokens_as_bearer() {
    let vectors = Vectors::read();
    let app = whoami(vectors.verifier());

    for name in [
        "person_with_cnf_jkt",
        "service_with_cnf_jkt",
        "person_mldsa44_with_cnf_jkt",
        "person_mldsa65_with_cnf_jkt",
    ] {
        let (status, body) = ask(&app, &[("authorization", &vectors.bearer(name))]).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{name}: {body}");
        assert_eq!(
            body, r#"{"error":"invalid_token","message":"invalid token"}"#,
            "{name}"
        );
    }
}

#[tokio::test]
async fn duplicate_and_empty_authorization_headers_are_refused() {
    let vectors = Vectors::read();
    let app = whoami(vectors.verifier());
    let person = vectors.bearer("person");

    // Two Authorization headers in one request must always be refused with 401.
    for headers in [
        vec![
            ("authorization", person.as_str()),
            ("authorization", person.as_str()),
        ],
        vec![
            ("authorization", person.as_str()),
            ("authorization", "Bearer other"),
        ],
        vec![
            ("authorization", "Basic YTpi"),
            ("authorization", person.as_str()),
        ],
        vec![("authorization", "Bearer ")],
        vec![("authorization", "Bearer")],
        vec![("authorization", "bearer anything")],
    ] {
        let (status, body) = ask(&app, &headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{headers:?}: {body}");
        assert!(
            body.contains(r#""error":"invalid_token""#),
            "{headers:?}: {body}"
        );
    }

    // Empty `Bearer ` and duplicate headers must fail with 401 before touching the key source,
    // even when keys are unavailable (never 503).
    let unavailable =
        TokenVerifier::with_key_finder(vectors.policy("default"), |_| Err(KeysUnavailable));
    let down_app = whoami(unavailable);
    for headers in [
        vec![("authorization", "Bearer ")],
        vec![
            ("authorization", person.as_str()),
            ("authorization", person.as_str()),
        ],
    ] {
        let (status, body) = ask(&down_app, &headers).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "{headers:?}: {body}");
        assert!(
            body.contains(r#""error":"invalid_token""#),
            "{headers:?}: {body}"
        );
    }
}

#[tokio::test]
async fn any_changed_character_spoils_a_token() {
    let vectors = Vectors::read();
    let verifier = vectors.verifier();
    let good = &vectors.tokens[0].token;
    verifier.verify(good).await.unwrap();
    for (i, byte) in good.bytes().enumerate() {
        let mut changed = good.as_bytes().to_vec();
        changed[i] = if byte == b'A' { b'B' } else { b'A' };
        let changed = String::from_utf8(changed).unwrap();
        let answer = verifier.verify(&changed).await;
        assert!(
            matches!(answer, Err(VerifyError::Refused(_))),
            "accepted with byte {i} changed: {answer:?}"
        );
    }
}

#[tokio::test]
async fn service_token_enforces_required_tenant_id() {
    let vectors = Vectors::read();
    let keys = KeySet::from_json(JWKS.as_bytes()).unwrap();
    let now = vectors.now;
    let service = &vectors
        .tokens
        .iter()
        .find(|case| case.name == "service")
        .unwrap()
        .token;

    let matching = vectors
        .policy("default")
        .require_tenant("0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01")
        .unwrap();
    let matching_verifier =
        TokenVerifier::with_key_set(matching, keys.clone()).with_clock(move || now);
    let claims = matching_verifier.verify(service).await.unwrap();
    assert_eq!(claims.principal_kind, PrincipalKind::Service);
    assert_eq!(claims.tenant_id, "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01");

    let other = vectors
        .policy("default")
        .require_tenant("0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b02")
        .unwrap();
    let other_verifier = TokenVerifier::with_key_set(other, keys).with_clock(move || now);
    let Err(VerifyError::Refused(refused)) = other_verifier.verify(service).await else {
        panic!("expected tenant_id_mismatch for service token");
    };
    assert_eq!(refused.reason().as_str(), "tenant_id_mismatch");
}

#[tokio::test]
async fn service_token_without_tenant_id_is_refused() {
    const TEST_JWKS: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"svc-test-1","x":"IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI"}]}"#;
    const SERVICE_WITH_TENANT: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiJzZXJ2aWNlOndvcmtlciIsImNsaWVudF9pZCI6IndvcmtlciIsImp0aSI6IjAxYTI5YzQ5LTczYTEtNzExZS1iMjc3LWQ4YWZiYjRiMjUyMiIsInRva2VuX3VzZSI6ImFjY2VzcyIsInByaW5jaXBhbF9raW5kIjoic2VydmljZSIsInNjb3BlcyI6WyJtZXRyaWNzOnJlYWQiXSwiaWF0IjoxNzk5OTk5OTkwLCJuYmYiOjE3OTk5OTk5OTAsImV4cCI6MTgwMDAwMDkwMCwidGVuYW50X2lkIjoiMGI5ZDZjMWUtNTJmNC00YzBhLThhNTctMWQzZTVmN2E5YjAxIn0.6WNOL5jDKFJBiVgKniXJPtr0OB3ujgAPS9UfWiFvSyWz0CLUZj2SAbbrjWN3NFYoKTcrrPT2FhZi7COxAmF0Bg";
    const SERVICE_WITHOUT_TENANT: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiJzZXJ2aWNlOndvcmtlciIsImNsaWVudF9pZCI6IndvcmtlciIsImp0aSI6IjAxYTI5YzQ5LTczYTEtNzExZS1iMjc3LWQ4YWZiYjRiMjUyMiIsInRva2VuX3VzZSI6ImFjY2VzcyIsInByaW5jaXBhbF9raW5kIjoic2VydmljZSIsInNjb3BlcyI6WyJtZXRyaWNzOnJlYWQiXSwiaWF0IjoxNzk5OTk5OTkwLCJuYmYiOjE3OTk5OTk5OTAsImV4cCI6MTgwMDAwMDkwMH0.8MBezUVECpSFdvA6lFSvHYtJJzA3UIbZNu2ERCW9Y1IudwbzyV0iQvJsJc7lGZS9T6hxBpC3uKtX2KJnTvTlCw";

    let vectors = Vectors::read();
    let keys = KeySet::from_json(TEST_JWKS.as_bytes()).unwrap();
    let now = vectors.now;
    let verifier =
        TokenVerifier::with_key_set(vectors.policy("default"), keys).with_clock(move || now);

    let accepted = verifier.verify(SERVICE_WITH_TENANT).await.unwrap();
    assert_eq!(accepted.principal_kind, PrincipalKind::Service);

    let Err(VerifyError::Refused(refused)) = verifier.verify(SERVICE_WITHOUT_TENANT).await else {
        panic!("expected tenant_id_missing for service token without tenant_id");
    };
    assert_eq!(refused.reason().as_str(), "tenant_id_missing");
}

#[tokio::test]
async fn clock_skew_and_size_boundaries_match_the_contract() {
    let vectors = Vectors::read();
    let keys = KeySet::from_json(JWKS.as_bytes()).unwrap();
    let person = &vectors
        .tokens
        .iter()
        .find(|case| case.name == "person")
        .unwrap()
        .token;
    // `person` has iat = nbf = 1799999990, exp = 1800000900.
    let nbf = 1_799_999_990_i64;
    let exp = 1_800_000_900_i64;

    for (policy_name, at, expected) in [
        ("no_tolerance", nbf - 1, Some("iat_in_future")),
        ("no_tolerance", nbf, None),
        ("no_tolerance", exp - 1, None),
        ("no_tolerance", exp, Some("expired")),
        ("default", nbf - 31, Some("iat_in_future")),
        ("default", nbf - 30, None),
        ("default", exp + 29, None),
        ("default", exp + 30, Some("expired")),
    ] {
        let verifier = TokenVerifier::with_key_set(vectors.policy(policy_name), keys.clone())
            .with_clock(move || at);
        match (verifier.verify(person).await, expected) {
            (Ok(_), None) => {}
            (Err(VerifyError::Refused(refused)), Some(want)) => {
                assert_eq!(refused.reason().as_str(), want, "{policy_name} @ {at}");
            }
            (other, want) => panic!("{policy_name} @ {at}: got {other:?}, want {want:?}"),
        }
    }

    let verifier = vectors.verifier();
    let oversized = "a".repeat(8193);
    for bad in ["", oversized.as_str()] {
        let Err(VerifyError::Refused(refused)) = verifier.verify(bad).await else {
            panic!("expected token_size refusal for len={}", bad.len());
        };
        assert_eq!(refused.reason().as_str(), "token_size");
    }
}

#[tokio::test]
async fn rfc7515_and_rfc8725_edge_cases() {
    // Signed with deterministic seed [0x42; 32], matching TEST_JWKS kid "svc-test-1".
    const TEST_JWKS: &str = r#"{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"svc-test-1","x":"IVL40Zt5HSRFMkLhXy6rbLfP-ntqXtMAl5YOBpiB2xI"}]}"#;
    // iat = 1800000000, nbf = 1800000060, exp = 1800000900, auth_time = 1800000000.
    const SKEW_TOKEN: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMGI5ZDZjMWUtNTJmNC00YzBhLThhNTctMWQzZTVmN2E5YjAxIiwicGxhY2VfaWQiOiIyYzRlNmE4MC0xMzU3LTQ5YmQtYTI0Ni04YWNlMDEyMzQ1NjciLCJzaWQiOiJzZXNzLTEiLCJtZW1iZXJzaGlwX3ZlciI6MSwiYXV0aF90aW1lIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm5iZiI6MTgwMDAwMDA2MCwiZXhwIjoxODAwMDAwOTAwfQ.R77AvlN0uY0yvn5-yelvO1qzO9jHEHOilb3IiufABo1KiybvusEA-tyI065aqccY6sJ4FaDtHvPOgmngvcWbAg";
    const CRIT_EXP: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEiLCJjcml0IjpbImV4cCJdfQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMGI5ZDZjMWUtNTJmNC00YzBhLThhNTctMWQzZTVmN2E5YjAxIiwicGxhY2VfaWQiOiIyYzRlNmE4MC0xMzU3LTQ5YmQtYTI0Ni04YWNlMDEyMzQ1NjciLCJzaWQiOiJzZXNzLTEiLCJtZW1iZXJzaGlwX3ZlciI6MSwiYXV0aF90aW1lIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm5iZiI6MTgwMDAwMDA2MCwiZXhwIjoxODAwMDAwOTAwfQ.zEiANZIFyRjHx6ljhdxuU5i9c9IabQrwqFPnARt5GJqLxtnSkDngjhRPGOVASRkdNasfOjxv8hUYJ0ZObhrABw";
    const ISS_TRAILING_SLASH: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QvIiwiYXVkIjoiaHR0cHM6Ly9hcGkuZXhhbXBsZS50ZXN0Iiwic3ViIjoiNmYxYzJhMzAtMGI3ZS00YzU1LTlkMWUtMmY2YjhhN2M0ZDAxIiwiY2xpZW50X2lkIjoid2ViIiwianRpIjoiMDFhMjljNDktNzNhMS03MTFlLWIyNzctZDhhZmJiNGIyNTIyIiwidG9rZW5fdXNlIjoiYWNjZXNzIiwicHJpbmNpcGFsX2tpbmQiOiJpbnRlcmFjdGl2ZSIsInRlbmFudF9pZCI6IjBiOWQ2YzFlLTUyZjQtNGMwYS04YTU3LTFkM2U1ZjdhOWIwMSIsInBsYWNlX2lkIjoiMmM0ZTZhODAtMTM1Ny00OWJkLWEyNDYtOGFjZTAxMjM0NTY3Iiwic2lkIjoic2Vzcy0xIiwibWVtYmVyc2hpcF92ZXIiOjEsImF1dGhfdGltZSI6MTgwMDAwMDAwMCwiaWF0IjoxODAwMDAwMDAwLCJuYmYiOjE4MDAwMDAwNjAsImV4cCI6MTgwMDAwMDkwMH0.XEWQaZDopT3DBwL43Pvc1mm2NMvq2gq_ekZu_O32HftLtTZ3iTPXpqPvHAy2QAIrrzUIW3SAbKx5SmRZJAIBBg";
    const ISS_UPPERCASE: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL0lTU1VFUi5FWEFNUExFLlRFU1QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMGI5ZDZjMWUtNTJmNC00YzBhLThhNTctMWQzZTVmN2E5YjAxIiwicGxhY2VfaWQiOiIyYzRlNmE4MC0xMzU3LTQ5YmQtYTI0Ni04YWNlMDEyMzQ1NjciLCJzaWQiOiJzZXNzLTEiLCJtZW1iZXJzaGlwX3ZlciI6MSwiYXV0aF90aW1lIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm5iZiI6MTgwMDAwMDA2MCwiZXhwIjoxODAwMDAwOTAwfQ.1-M5VS7xAlL0H3ZddHo6-0wdzmbVmd9Z1RKximQCsLdR5ImlNm1ZPCxVzASxxFZaFomi32PLcvwyoe1sUQxkBQ";
    const TENANT_UPPERCASE: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMEI5RDZDMUUtNTJGNC00QzBBLThBNTctMUQzRTVGN0E5QjAxIiwicGxhY2VfaWQiOiIyYzRlNmE4MC0xMzU3LTQ5YmQtYTI0Ni04YWNlMDEyMzQ1NjciLCJzaWQiOiJzZXNzLTEiLCJtZW1iZXJzaGlwX3ZlciI6MSwiYXV0aF90aW1lIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm5iZiI6MTgwMDAwMDA2MCwiZXhwIjoxODAwMDAwOTAwfQ.jZ9hb5UeuUkZMR-IOIf1J2Je6_E2LXlkrkPJmdSPnFwlI0_fiXQ-LLYoHQ4ugnVCoWy8JJIOBsko5lr9WcaUDA";
    const TENANT_NO_HYPHENS: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMGI5ZDZjMWU1MmY0NGMwYThhNTcxZDNlNWY3YTliMDEiLCJwbGFjZV9pZCI6IjJjNGU2YTgwLTEzNTctNDliZC1hMjQ2LThhY2UwMTIzNDU2NyIsInNpZCI6InNlc3MtMSIsIm1lbWJlcnNoaXBfdmVyIjoxLCJhdXRoX3RpbWUiOjE4MDAwMDAwMDAsImlhdCI6MTgwMDAwMDAwMCwibmJmIjoxODAwMDAwMDYwLCJleHAiOjE4MDAwMDA5MDB9.BXRqxVDbY0Vh8P_IokvbZ0SbjbfQ6yHbcl2ycBv7Wz3iub28E0qg8TzMta1jWr8askJxoftmxPB49OhSRMubDg";
    const PLACE_UPPERCASE: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMGI5ZDZjMWUtNTJmNC00YzBhLThhNTctMWQzZTVmN2E5YjAxIiwicGxhY2VfaWQiOiIyQzRFNkE4MC0xMzU3LTQ5QkQtQTI0Ni04QUNFMDEyMzQ1NjciLCJzaWQiOiJzZXNzLTEiLCJtZW1iZXJzaGlwX3ZlciI6MSwiYXV0aF90aW1lIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm5iZiI6MTgwMDAwMDA2MCwiZXhwIjoxODAwMDAwOTAwfQ.gsWJapue3WyHYBJECppSsdY4IbQB6JI8JxJymMz1PIPmLeYPpUY1VF4A5LJKQ8V5eH3SCnrvOSa0EmBlpOjdAw";
    const PLACE_NON_HEX: &str = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InN2Yy10ZXN0LTEifQ.eyJpc3MiOiJodHRwczovL2lzc3Vlci5leGFtcGxlLnRlc3QiLCJhdWQiOiJodHRwczovL2FwaS5leGFtcGxlLnRlc3QiLCJzdWIiOiI2ZjFjMmEzMC0wYjdlLTRjNTUtOWQxZS0yZjZiOGE3YzRkMDEiLCJjbGllbnRfaWQiOiJ3ZWIiLCJqdGkiOiIwMWEyOWM0OS03M2ExLTcxMWUtYjI3Ny1kOGFmYmI0YjI1MjIiLCJ0b2tlbl91c2UiOiJhY2Nlc3MiLCJwcmluY2lwYWxfa2luZCI6ImludGVyYWN0aXZlIiwidGVuYW50X2lkIjoiMGI5ZDZjMWUtNTJmNC00YzBhLThhNTctMWQzZTVmN2E5YjAxIiwicGxhY2VfaWQiOiIyYzRlNmE4MC0xMzU3LTQ5YmQtYTI0Ni04YWNlMDEyMzQ1NnoiLCJzaWQiOiJzZXNzLTEiLCJtZW1iZXJzaGlwX3ZlciI6MSwiYXV0aF90aW1lIjoxODAwMDAwMDAwLCJpYXQiOjE4MDAwMDAwMDAsIm5iZiI6MTgwMDAwMDA2MCwiZXhwIjoxODAwMDAwOTAwfQ.XpP4a35AnTQh3XV7gXKauexalCSQoed26UC7yeQbQVkYOCHXlUtazPNF5iASBakQkjoWvehLY7L_jzCFQyYmAw";

    let vectors = Vectors::read();
    let keys = KeySet::from_json(TEST_JWKS.as_bytes()).unwrap();
    let lookups = Arc::new(AtomicUsize::new(0));
    let counter = Arc::clone(&lookups);
    let keys_for_finder = keys.clone();
    let counted_verifier = TokenVerifier::with_key_finder(vectors.policy("default"), move |kid| {
        counter.fetch_add(1, Ordering::Relaxed);
        Ok(keys_for_finder.get(kid))
    })
    .with_clock(|| 1_800_000_060);

    // Legitimately signed token with `crit: ["exp"]` must be refused before key lookup.
    let Err(VerifyError::Refused(refused)) = counted_verifier.verify(CRIT_EXP).await else {
        panic!("expected header_fields for crit");
    };
    assert_eq!(refused.reason().as_str(), "header_fields");

    // 64 KiB, 4 MiB, crafted unknown-kid + invalid base64, and multi-byte UTF-8 (> 8192 bytes)
    // must be refused by size before base64 decoding or key lookup.
    let unknown_hdr = "eyJhbGciOiJFZERTQSIsInR5cCI6ImF0K2p3dCIsImtpZCI6InVua25vd24ta2lkIn0";
    let crafted_oversized = format!("{unknown_hdr}.{}.sig", "!".repeat(65_536));
    let kib64 = "a".repeat(65_536);
    let mib4 = "a".repeat(4 * 1024 * 1024);
    let multibyte = "\u{00e9}".repeat(4097);
    for huge in [
        kib64.as_str(),
        mib4.as_str(),
        crafted_oversized.as_str(),
        multibyte.as_str(),
    ] {
        let Err(VerifyError::Refused(refused)) = counted_verifier.verify(huge).await else {
            panic!("expected token_size refusal for len={}", huge.len());
        };
        assert_eq!(refused.reason().as_str(), "token_size");
    }
    assert_eq!(
        lookups.load(Ordering::Relaxed),
        0,
        "header/size refusals must never touch the key source"
    );

    // Oversized Bearer header through the Axum extractor returns 401 without touching keys.
    let bearer_64k = format!("Bearer {kib64}");
    let (status, body) = ask(&whoami(counted_verifier), &[("authorization", &bearer_64k)]).await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert!(body.contains(r#""error":"invalid_token""#), "{body}");
    assert_eq!(lookups.load(Ordering::Relaxed), 0);

    // Independent iat / nbf / exp boundaries at default clock_skew_secs = 30.
    for (at, want) in [
        (1_799_999_969, Some("iat_in_future")),
        (1_799_999_970, Some("nbf_in_future")),
        (1_800_000_029, Some("nbf_in_future")),
        (1_800_000_030, None),
        (1_800_000_929, None),
        (1_800_000_930, Some("expired")),
    ] {
        let verifier = TokenVerifier::with_key_set(vectors.policy("default"), keys.clone())
            .with_clock(move || at);
        match (verifier.verify(SKEW_TOKEN).await, want) {
            (Ok(_), None) => {}
            (Err(VerifyError::Refused(refused)), Some(expected)) => {
                assert_eq!(refused.reason().as_str(), expected, "@ {at}");
            }
            (other, expected) => panic!("@ {at}: got {other:?}, want {expected:?}"),
        }
    }

    // Exact issuer matching and strict lowercase canonical UUID validation.
    let verifier =
        TokenVerifier::with_key_set(vectors.policy("default"), keys).with_clock(|| 1_800_000_060);
    for (name, token, expected) in [
        ("iss_trailing_slash", ISS_TRAILING_SLASH, "iss_mismatch"),
        ("iss_uppercase", ISS_UPPERCASE, "iss_mismatch"),
        ("tenant_uppercase", TENANT_UPPERCASE, "tenant_id_invalid"),
        ("tenant_no_hyphens", TENANT_NO_HYPHENS, "tenant_id_invalid"),
        ("place_uppercase", PLACE_UPPERCASE, "place_id_invalid"),
        ("place_non_hex", PLACE_NON_HEX, "place_id_invalid"),
    ] {
        let Err(VerifyError::Refused(refused)) = verifier.verify(token).await else {
            panic!("{name}: expected {expected}");
        };
        assert_eq!(refused.reason().as_str(), expected, "{name}");
    }
}

#[tokio::test]
async fn missing_keys_are_not_a_refusal() {
    let vectors = Vectors::read();
    let unavailable =
        TokenVerifier::with_key_finder(vectors.policy("default"), |_| Err(KeysUnavailable));
    let nobody = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", nobody.local_addr().unwrap());
    drop(nobody);
    let unreachable = TokenVerifier::new(&address, vectors.policy("default")).unwrap();

    for verifier in [unavailable, unreachable] {
        let person = vectors.bearer("person");
        let (status, body) = ask(&whoami(verifier), &[("authorization", &person)]).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert!(body.contains(r#""error":"keys_unavailable""#), "{body}");
    }
}

/// The state of a project with a verifier in it.
struct Project {
    tokens: TokenVerifier,
}

impl FromRef<Project> for TokenVerifier {
    fn from_ref(project: &Project) -> Self {
        project.tokens.clone()
    }
}

#[tokio::test]
async fn verifier_may_be_a_part_of_a_shared_state() {
    let vectors = Vectors::read();
    let app = whoami(Arc::new(Project {
        tokens: vectors.verifier(),
    }));
    let person = vectors.bearer("person");
    assert_eq!(
        ask(&app, &[("authorization", &person)]).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn duplicate_authorization_headers_are_refused() {
    let vectors = Vectors::read();
    let app = whoami(vectors.verifier());
    let person = vectors.bearer("person");
    let (status, _) = ask(
        &app,
        &[
            ("authorization", &person),
            ("authorization", "Bearer something-else"),
        ],
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
}
