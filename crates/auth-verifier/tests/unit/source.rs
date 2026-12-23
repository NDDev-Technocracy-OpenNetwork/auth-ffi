//! When keys are loaded. The clock of Tokio stands still and jumps, so hours take no time.

use std::collections::HashSet;
use std::sync::atomic::{AtomicUsize, Ordering};

use nddev_auth_verifier_core::{AccessPolicy, PrincipalKind, Reason};
use tokio::time::sleep;

use super::*;
use crate::fetch::FetchError;
use crate::verifier::{VerifyError, verify_with};

const SECOND: Duration = Duration::from_secs(1);
const VECTORS_TOKENS: &str = include_str!("../../../../vectors/tokens.json");
const VECTORS_JWKS: &str = include_str!("../../../../vectors/jwks.json");

/// Answers after a second, counts the loads, and can be down.
#[derive(Default)]
struct Server {
    loads: AtomicUsize,
    answer: Mutex<Option<String>>,
    is_silent: bool,
}

impl Fetch for Arc<Server> {
    async fn fetch(&self) -> Result<Vec<u8>, FetchError> {
        self.loads.fetch_add(1, Ordering::Relaxed);
        if self.is_silent {
            std::future::pending::<()>().await;
        }
        sleep(SECOND).await;
        let answer = self.answer.lock().unwrap().clone();
        answer
            .map(String::into_bytes)
            .ok_or_else(|| FetchError("down".to_owned()))
    }
}

impl Server {
    fn publish(&self, text: impl Into<String>) {
        *self.answer.lock().unwrap() = Some(text.into());
    }

    fn go_down(&self) {
        *self.answer.lock().unwrap() = None;
    }

    fn loads(&self) -> usize {
        self.loads.load(Ordering::Relaxed)
    }
}

type Source = Arc<KeySource<Arc<Server>>>;

fn source() -> (Arc<Server>, Source) {
    let server = Arc::new(Server::default());
    (
        Arc::clone(&server),
        Arc::new(KeySource::new(Arc::clone(&server))),
    )
}

/// A source that has loaded this set.
async fn loaded(text: String) -> (Arc<Server>, Source) {
    let (server, source) = source();
    server.publish(text);
    source.current().await.unwrap();
    assert_eq!(server.loads(), 1);
    (server, source)
}

/// A key of the test tokens under other names.
fn set(generation: &str, kids: &[&str]) -> String {
    let keys: Vec<String> = kids
        .iter()
        .map(|kid| {
            format!(
                r#"{{"kty":"OKP","crv":"Ed25519","kid":"{kid}","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"}}"#
            )
        })
        .collect();
    format!(r#"{{{generation}"keys":[{}]}}"#, keys.join(","))
}

/// Asks for a key and proves that the answer did not wait for the network.
async fn has(source: &Source, kid: &str) -> bool {
    let start = Instant::now();
    let keys = source.current().await.unwrap();
    assert_eq!(start.elapsed(), Duration::ZERO, "waited for the network");
    keys.get(kid).is_some()
}

async fn has_no_keys(source: &Source) {
    let start = Instant::now();
    assert_eq!(source.current().await, Err(KeysUnavailable));
    assert_eq!(start.elapsed(), Duration::ZERO, "waited during the pause");
}

#[tokio::test(start_paused = true)]
async fn first_callers_share_one_load() {
    let (server, source) = source();
    server.publish(set("", &["a"]));
    let callers: Vec<_> = (0..100)
        .map(|_| {
            let source = Arc::clone(&source);
            tokio::spawn(async move { source.current().await.unwrap().get("a").is_some() })
        })
        .collect();
    for caller in callers {
        assert!(caller.await.unwrap());
    }
    assert_eq!(server.loads(), 1);
}

#[tokio::test(start_paused = true)]
async fn slow_server_gets_one_request_at_a_time() {
    let (server, source) = source();
    server.publish(set("", &["a"]));
    source.key_is_unknown();
    sleep(SECOND / 2).await;
    source.key_is_unknown();
    source.current().await.unwrap();
    assert_eq!(server.loads(), 1);
}

#[tokio::test(start_paused = true)]
async fn silent_server_holds_the_first_caller_for_five_seconds() {
    let server = Arc::new(Server {
        is_silent: true,
        ..Server::default()
    });
    let source = Arc::new(KeySource::new(Arc::clone(&server)));
    let start = Instant::now();
    assert_eq!(source.current().await, Err(KeysUnavailable));
    assert_eq!(start.elapsed().as_secs(), 5);
    has_no_keys(&source).await;
    assert_eq!(server.loads(), 1);
}

#[tokio::test(start_paused = true)]
async fn new_key_arrives_on_the_side_and_a_withdrawn_one_leaves() {
    let (server, source) = loaded(set("", &["a"])).await;
    server.publish(set("", &["a", "b"]));
    sleep(298 * SECOND).await;
    assert!(has(&source, "a").await);
    sleep(SECOND / 2).await;
    assert_eq!(server.loads(), 1);
    sleep(SECOND / 2).await;
    assert!(!has(&source, "b").await);
    sleep(2 * SECOND).await;
    assert!(has(&source, "b").await);
    assert_eq!(server.loads(), 2);

    server.publish(set("", &["b"]));
    sleep(300 * SECOND).await;
    assert!(has(&source, "a").await);
    sleep(2 * SECOND).await;
    assert!(!has(&source, "a").await);
}

#[tokio::test(start_paused = true)]
async fn invented_keys_do_not_flood_the_server() {
    let (server, source) = loaded(set("", &["a"])).await;
    // 1000 tokens in 100 seconds, while the server first works and then fails.
    for i in 0..1000 {
        if i == 500 {
            server.go_down();
        }
        assert!(has(&source, "a").await);
        source.key_is_unknown();
        sleep(SECOND / 10).await;
    }
    assert_eq!(server.loads(), 1 + 3);
}

#[tokio::test(start_paused = true)]
async fn pause_grows_with_every_failure_and_a_success_ends_it() {
    let (server, source) = source();
    assert_eq!(source.current().await, Err(KeysUnavailable));
    for (failures, pause) in [1, 2, 4, 8, 16, 30, 30].into_iter().enumerate() {
        for _ in 1..pause * 10 {
            has_no_keys(&source).await;
            sleep(SECOND / 10).await;
        }
        assert_eq!(server.loads(), failures + 1);
        sleep(SECOND / 10 + pause * SECOND / 5).await;
        assert_eq!(source.current().await, Err(KeysUnavailable));
        assert_eq!(server.loads(), failures + 2);
    }

    server.publish(set("", &["a"]));
    sleep(36 * SECOND).await;
    source.current().await.unwrap();
    server.go_down();
    sleep(300 * SECOND).await;
    assert!(has(&source, "a").await);
    sleep(SECOND * 11 / 5).await;
    assert!(has(&source, "a").await);
    sleep(SECOND).await;
    assert_eq!(server.loads(), 9 + 2);
}

#[test]
fn pause_is_random_and_never_shorter() {
    for (failures, least) in [
        (1, 1),
        (2, 2),
        (3, 4),
        (4, 8),
        (5, 16),
        (6, 30),
        (u32::MAX, 30),
    ] {
        let least = Duration::from_secs(least);
        let seen: HashSet<Duration> = (0..100).map(|_| pause_after(failures)).collect();
        assert!(seen.iter().all(|p| *p >= least && *p <= least * 6 / 5));
        assert!(seen.len() > 50, "{failures}: {} pauses", seen.len());
    }
}

#[tokio::test(start_paused = true)]
async fn old_keys_work_for_an_hour_without_the_server() {
    let (server, source) = loaded(set("", &["a"])).await;
    server.go_down();
    // The age counts from the start of the load, which took one second.
    for _ in 0..3598 {
        assert!(has(&source, "a").await);
        sleep(SECOND).await;
    }
    sleep(2 * SECOND).await;
    let expired = source.current().await;
    assert_eq!(expired, Err(KeysUnavailable));

    server.publish(set("", &["a"]));
    sleep(37 * SECOND).await;
    assert!(source.current().await.unwrap().get("a").is_some());
}

#[tokio::test(start_paused = true)]
async fn caller_that_gives_up_does_not_stop_the_load() {
    let (server, source) = source();
    server.publish(set("", &["a"]));
    let impatient = timeout(SECOND / 1000, source.current()).await;
    assert!(impatient.is_err());
    sleep(SECOND).await;
    assert!(has(&source, "a").await);
    assert_eq!(server.loads(), 1);
}

#[tokio::test(start_paused = true)]
async fn bad_or_older_set_does_not_replace_the_keys() {
    for next in [
        "<html>".to_owned(),
        r#"{"keys":[]}"#.to_owned(),
        set(r#""generation":6,"#, &["b"]),
        set("", &["b"]),
        set(r#""generation":7,"#, &["b"]),
    ] {
        let (server, source) = loaded(set(r#""generation":7,"#, &["a"])).await;
        server.publish(&next);
        sleep(300 * SECOND).await;
        has(&source, "a").await;
        sleep(2 * SECOND).await;
        assert!(
            has(&source, "a").await && !has(&source, "b").await,
            "{next}"
        );

        server.publish(set(r#""generation":8,"#, &["b"]));
        sleep(30 * SECOND).await;
        has(&source, "b").await;
        sleep(2 * SECOND).await;
        assert!(has(&source, "b").await, "{next}");
    }
}

fn policy() -> AccessPolicy {
    AccessPolicy::new("https://a.test", "https://b.test", &PrincipalKind::ALL).unwrap()
}

#[tokio::test(start_paused = true)]
async fn token_with_an_unknown_key_is_refused_at_once_and_starts_a_load() {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS_TOKENS).unwrap();
    let token = vectors["tokens"][0]["token"].as_str().unwrap();
    let (server, source) = loaded(set("", &["a"])).await;
    for loads in [1, 2, 3] {
        let start = Instant::now();
        let answer = verify_with(&source, &policy(), token, 0).await;
        assert_eq!(start.elapsed(), Duration::ZERO);
        let Err(VerifyError::Refused(refused)) = answer else {
            panic!("{answer:?}");
        };
        assert_eq!(refused.reason(), Reason::KeyUnknown);
        // The first token comes right after a load: it is too early for another one.
        sleep(31 * SECOND).await;
        assert_eq!(server.loads(), loads);
    }
}

#[tokio::test(start_paused = true)]
async fn without_keys_nothing_is_said_about_a_token() {
    let (server, source) = source();
    for _ in 0..20 {
        let answer = verify_with(&source, &policy(), "junk", 0).await;
        assert_eq!(answer, Err(VerifyError::KeysUnavailable(KeysUnavailable)));
    }
    assert_eq!(server.loads(), 1);
}

#[tokio::test(start_paused = true)]
async fn key_rotation_v1_to_v2_overlap_verifies_real_tokens_and_cuts_over() {
    const X1: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";
    const X2: &str = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E";
    let publish = |generation: u64, pairs: &[(&str, &str)]| {
        let keys: Vec<String> = pairs
            .iter()
            .map(|(kid, x)| format!(r#"{{"kty":"OKP","crv":"Ed25519","kid":"{kid}","x":"{x}"}}"#))
            .collect();
        format!(
            r#"{{"generation":{generation},"keys":[{}]}}"#,
            keys.join(",")
        )
    };

    let vectors: serde_json::Value = serde_json::from_str(VECTORS_TOKENS).unwrap();
    let now = vectors["now"].as_i64().unwrap();
    let token_by_name = |name: &str| {
        vectors["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let v1_token = token_by_name("person");
    let v2_token = token_by_name("second_key");
    let policy = AccessPolicy::new(
        "https://issuer.example.test",
        "https://api.example.test",
        &PrincipalKind::ALL,
    )
    .unwrap();

    // Phase 1: only v1 (`access-1`) is published.
    let (server, source) = loaded(publish(1, &[("access-1", X1)])).await;
    let claims_v1 = verify_with(&source, &policy, &v1_token, now).await.unwrap();
    assert_eq!(claims_v1.kid, "access-1");
    let unknown_v2 = verify_with(&source, &policy, &v2_token, now).await;
    assert!(matches!(
        unknown_v2,
        Err(VerifyError::Refused(refused)) if refused.reason() == Reason::KeyUnknown
    ));

    // Phase 2: overlap window publishes both v1 (`access-1`) and v2 (`access-2`).
    server.publish(publish(2, &[("access-1", X1), ("access-2", X2)]));
    sleep(31 * SECOND).await;
    // Unknown `access-2` triggers a background refresh after cooldown.
    let _ = verify_with(&source, &policy, &v2_token, now).await;
    sleep(2 * SECOND).await;
    assert_eq!(
        verify_with(&source, &policy, &v1_token, now)
            .await
            .unwrap()
            .kid,
        "access-1"
    );
    assert_eq!(
        verify_with(&source, &policy, &v2_token, now)
            .await
            .unwrap()
            .kid,
        "access-2"
    );

    // Phase 3: cutover retires v1 (`access-1`), leaving only v2 (`access-2`).
    server.publish(publish(3, &[("access-2", X2)]));
    sleep(300 * SECOND).await;
    assert_eq!(
        verify_with(&source, &policy, &v2_token, now)
            .await
            .unwrap()
            .kid,
        "access-2"
    );
    sleep(2 * SECOND).await;
    assert_eq!(
        verify_with(&source, &policy, &v2_token, now)
            .await
            .unwrap()
            .kid,
        "access-2"
    );
    let retired_v1 = verify_with(&source, &policy, &v1_token, now).await;
    assert!(matches!(
        retired_v1,
        Err(VerifyError::Refused(refused)) if refused.reason() == Reason::KeyUnknown
    ));
}

#[tokio::test(start_paused = true)]
async fn concurrent_unknown_kids_coalesce_to_one_refresh_and_respect_failure_backoff() {
    let vectors: serde_json::Value = serde_json::from_str(VECTORS_TOKENS).unwrap();
    let now = vectors["now"].as_i64().unwrap();
    let v2_token = vectors["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "second_key")
        .unwrap()["token"]
        .as_str()
        .unwrap()
        .to_owned();
    let policy = Arc::new(
        AccessPolicy::new(
            "https://issuer.example.test",
            "https://api.example.test",
            &PrincipalKind::ALL,
        )
        .unwrap(),
    );

    let (server, source) = loaded(set("", &["access-1"])).await;
    sleep(31 * SECOND).await;

    // 100 concurrent requests with an unknown kid must trigger at most 1 background refresh.
    let callers: Vec<_> = (0..100)
        .map(|_| {
            let source = Arc::clone(&source);
            let policy = Arc::clone(&policy);
            let token = v2_token.clone();
            tokio::spawn(async move { verify_with(&source, &policy, &token, now).await })
        })
        .collect();
    for caller in callers {
        assert!(matches!(
            caller.await.unwrap(),
            Err(VerifyError::Refused(refused)) if refused.reason() == Reason::KeyUnknown
        ));
    }
    sleep(2 * SECOND).await;
    assert_eq!(server.loads(), 2);

    // After 6+ consecutive failures, backoff exceeds 30s and an unknown kid must not bypass it.
    server.go_down();
    {
        let mut state = source.state();
        state.failures = 6;
        state.pause = Duration::from_secs(36);
        state.finished_at = Some(Instant::now());
    }
    sleep(31 * SECOND).await;
    let _ = verify_with(&source, &policy, &v2_token, now).await;
    sleep(2 * SECOND).await;
    assert_eq!(
        server.loads(),
        2,
        "unknown kid bypassed failure backoff pause"
    );
}

#[tokio::test(start_paused = true)]
async fn mixed_ed25519_and_mldsa_jwks_with_foreign_algorithms_verifies_all_three() {
    const X1: &str = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w";
    let vectors: serde_json::Value = serde_json::from_str(VECTORS_TOKENS).unwrap();
    let now = vectors["now"].as_i64().unwrap();
    let token_by_name = |name: &str| {
        vectors["tokens"]
            .as_array()
            .unwrap()
            .iter()
            .find(|case| case["name"] == name)
            .unwrap()["token"]
            .as_str()
            .unwrap()
            .to_owned()
    };
    let policy = AccessPolicy::new(
        "https://issuer.example.test",
        "https://api.example.test",
        &PrincipalKind::ALL,
    )
    .unwrap();

    // Inject foreign RSA/EC/Ed448/enc keys alongside the mixed Ed25519 + ML-DSA-44 + ML-DSA-65 set.
    let mut jwks: serde_json::Value = serde_json::from_str(VECTORS_JWKS).unwrap();
    let keys = jwks["keys"].as_array_mut().unwrap();
    keys.insert(
        0,
        serde_json::json!({"kty": "RSA", "kid": "rsa-1", "n": "AQAB", "e": "AQAB"}),
    );
    keys.insert(
        1,
        serde_json::json!({"kty": "EC", "crv": "P-256", "kid": "access-1", "x": "AA", "y": "AA"}),
    );
    keys.insert(
        2,
        serde_json::json!({"kty": "OKP", "crv": "Ed448", "kid": "ed448-1", "x": "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"}),
    );
    keys.insert(
        3,
        serde_json::json!({"kty": "OKP", "crv": "Ed25519", "use": "enc", "kid": "enc-1", "x": "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"}),
    );
    jwks["generation"] = serde_json::json!(1);

    let (server, source) = loaded(jwks.to_string()).await;
    for (case_name, expected_kid) in [
        ("person", "access-1"),
        ("person_mldsa44", "mldsa44-1"),
        ("service_mldsa44", "mldsa44-1"),
        ("person_mldsa65", "mldsa65-1"),
        ("service_mldsa65", "mldsa65-1"),
    ] {
        let claims = verify_with(&source, &policy, &token_by_name(case_name), now)
            .await
            .unwrap();
        assert_eq!(claims.kid, expected_kid, "{case_name}");
    }

    // Malformed JWKs (invalid base64url, short key, bad key next to good key, corrupt JSON,
    // ML-DSA private key) must be rejected without panicking and preserve cached keys.
    let v1_token = token_by_name("person");
    for broken in [
        r#"{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"!!!not-base64url!!!"}]}"#,
        r#"{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"AAAA"}]}"#,
        r#"{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1wA"}]}"#,
        &format!(
            r#"{{"generation":2,"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"{X1}"}},{{"kty":"OKP","crv":"Ed25519","kid":"bad-2","x":"short"}}]}}"#
        ),
        r#"{"generation":2,"keys":[{"kty":"AKP","alg":"ML-DSA-44","kid":"mldsa44-1","pub":"AAAA","priv":"BBBB"}]}"#,
        r#"{"keys":[truncated"#,
    ] {
        server.publish(broken);
        sleep(300 * SECOND).await;
        assert_eq!(
            verify_with(&source, &policy, &v1_token, now)
                .await
                .unwrap()
                .kid,
            "access-1",
            "stale cache should keep serving valid token while broken JWKS loads: {broken}"
        );
        sleep(2 * SECOND).await;
        assert_eq!(
            verify_with(&source, &policy, &v1_token, now)
                .await
                .unwrap()
                .kid,
            "access-1",
            "broken JWKS must not overwrite valid cached key: {broken}"
        );
    }
}
