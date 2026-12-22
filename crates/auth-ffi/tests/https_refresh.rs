use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::{Signer as _, SigningKey};
use nddev_auth_verify::{
    NDDEV_AUTH_STATUS_INVALID_TOKEN, NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE, NDDEV_AUTH_STATUS_OK,
    nddev_auth_v1_close, nddev_auth_v1_open, nddev_auth_v1_refresh, nddev_auth_v1_verify,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio_rustls::TlsAcceptor;

const ISSUER: &str = "https://issuer.example.test";
const AUDIENCE: &str = "https://api.example.test";

#[derive(Clone)]
enum MockResponse {
    Ok {
        etag: String,
        body: String,
    },
    Redirect {
        location: String,
    },
    Oversized {
        size: usize,
    },
    ServerError,
}

struct LocalHttpsJwksServer {
    url: String,
    ca_pem: String,
    response: Arc<Mutex<MockResponse>>,
    hits: Arc<AtomicUsize>,
    not_modified_hits: Arc<AtomicUsize>,
    shutdown_tx: Option<oneshot::Sender<()>>,
    join: Option<thread::JoinHandle<()>>,
}

impl LocalHttpsJwksServer {
    #[allow(clippy::too_many_lines)]
    fn start(initial: MockResponse) -> Self {
        // Generate fresh synthetic CA + leaf server cert for 127.0.0.1 using aws-lc-rs.
        let mut ca_params = CertificateParams::default();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_key = KeyPair::generate().expect("generate CA key");
        let ca_cert = ca_params.self_signed(&ca_key).expect("self-sign CA");
        let ca_pem = ca_cert.pem();
        let issuer = Issuer::new(ca_params, ca_key);

        let leaf_params =
            CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()])
                .expect("leaf params");
        let leaf_key = KeyPair::generate().expect("leaf key");
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &issuer)
            .expect("sign leaf cert");

        let provider = Arc::new(aws_lc_rs::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_no_client_auth()
            .with_single_cert(
                vec![leaf_cert.der().clone()],
                rustls_pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der())
                    .expect("leaf private key"),
            )
            .expect("server TLS config");
        let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

        let response = Arc::new(Mutex::new(initial));
        let hits = Arc::new(AtomicUsize::new(0));
        let not_modified_hits = Arc::new(AtomicUsize::new(0));
        let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);
        let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

        let resp_clone = Arc::clone(&response);
        let hits_clone = Arc::clone(&hits);
        let nm_clone = Arc::clone(&not_modified_hits);

        let join = thread::spawn(move || {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .expect("test server tokio rt");

            rt.block_on(async move {
                let listener = TcpListener::bind("127.0.0.1:0")
                    .await
                    .expect("bind loopback");
                let addr = listener.local_addr().expect("local addr");
                addr_tx.send(addr).expect("send addr");

                loop {
                    tokio::select! {
                        biased;
                        _ = &mut shutdown_rx => break,
                        accept_res = listener.accept() => {
                            let Ok((stream, _)) = accept_res else { break; };
                            let acceptor = acceptor.clone();
                            let resp_state = Arc::clone(&resp_clone);
                            let hits_ref = Arc::clone(&hits_clone);
                            let nm_ref = Arc::clone(&nm_clone);

                            tokio::spawn(async move {
                                let Ok(mut tls) = acceptor.accept(stream).await else { return; };
                                let mut req_buf = [0u8; 4096];
                                let Ok(n) = tls.read(&mut req_buf).await else { return; };
                                if n == 0 {
                                    return;
                                }
                                let req_text = String::from_utf8_lossy(&req_buf[..n]);
                                let if_none_match = req_text
                                    .lines()
                                    .find_map(|line| {
                                        let (k, v) = line.split_once(':')?;
                                        if k.eq_ignore_ascii_case("if-none-match") {
                                            Some(v.trim().to_owned())
                                        } else {
                                            None
                                        }
                                    });

                                hits_ref.fetch_add(1, Ordering::SeqCst);
                                let current = resp_state.lock().expect("resp lock").clone();
                                let wire = match current {
                                    MockResponse::Ok { etag, body } => {
                                        if if_none_match.as_deref() == Some(etag.as_str()) {
                                            nm_ref.fetch_add(1, Ordering::SeqCst);
                                            format!(
                                                "HTTP/1.1 304 Not Modified\r\nETag: {etag}\r\nCache-Control: max-age=60\r\nConnection: close\r\n\r\n"
                                            )
                                        } else {
                                            format!(
                                                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nETag: {etag}\r\nCache-Control: max-age=60\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                                body.len(),
                                                body
                                            )
                                        }
                                    }
                                    MockResponse::Redirect { location } => format!(
                                        "HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                                    ),
                                    MockResponse::Oversized { size } => {
                                        let pad = "a".repeat(size);
                                        format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            pad.len(),
                                            pad
                                        )
                                    }
                                    MockResponse::ServerError => {
                                        "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                                    }
                                };
                                let _ = tls.write_all(wire.as_bytes()).await;
                                let _ = tls.shutdown().await;
                            });
                        }
                    }
                }
            });
        });

        let addr = addr_rx.recv().expect("recv addr");
        Self {
            url: format!("https://127.0.0.1:{}/jwks.json", addr.port()),
            ca_pem,
            response,
            hits,
            not_modified_hits,
            shutdown_tx: Some(shutdown_tx),
            join: Some(join),
        }
    }

    fn set_response(&self, resp: MockResponse) {
        *self.response.lock().expect("resp lock") = resp;
    }

    fn stop(&mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for LocalHttpsJwksServer {
    fn drop(&mut self) {
        self.stop();
    }
}

fn jwks_json(generation: u64, keys: &[(&str, &SigningKey)]) -> String {
    let arr: Vec<Value> = keys
        .iter()
        .map(|(kid, sk)| {
            json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "kid": kid,
                "use": "sig",
                "alg": "EdDSA",
                "key_ops": ["verify"],
                "x": URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes())
            })
        })
        .collect();
    json!({
        "generation": generation,
        "keys": arr
    })
    .to_string()
}

fn sign_live_token(kid: &str, sk: &SigningKey) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let hdr = format!(r#"{{"typ":"at+jwt","alg":"EdDSA","kid":"{kid}"}}"#);
    let payload = json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "service:cli-https",
        "client_id": "cli-https",
        "token_use": "access",
        "principal_kind": "service",
        "tenant_id": "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
        "scopes": [],
        "jti": format!("jti-{kid}"),
        "iat": now - 5,
        "nbf": now - 5,
        "exp": now + 600
    });
    let h = URL_SAFE_NO_PAD.encode(hdr.as_bytes());
    let p = URL_SAFE_NO_PAD.encode(payload.to_string().as_bytes());
    let input = format!("{h}.{p}");
    let sig = sk.sign(input.as_bytes());
    let s = URL_SAFE_NO_PAD.encode(sig.to_bytes());
    format!("{input}.{s}")
}

fn verify_once(handle: u64, jwt: &str) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; 4096];
    let mut written = 0usize;
    let st = unsafe {
        nddev_auth_v1_verify(
            handle,
            jwt.as_ptr(),
            jwt.len(),
            out.as_mut_ptr(),
            out.len(),
            &raw mut written,
        )
    };
    out.truncate(written);
    (st, out)
}

fn wait_until(timeout: Duration, mut pred: impl FnMut() -> bool) -> bool {
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if pred() {
            return true;
        }
        thread::sleep(Duration::from_millis(20));
    }
    pred()
}

#[test]
#[allow(clippy::too_many_lines)]
fn real_https_jwks_fetch_etag_rotation_guards_and_hard_expiry() {
    let k1 = SigningKey::from_bytes(&[0x11u8; 32]);
    let k2 = SigningKey::from_bytes(&[0x22u8; 32]);
    let k_bad = SigningKey::from_bytes(&[0x33u8; 32]);

    let mut server = LocalHttpsJwksServer::start(MockResponse::Ok {
        etag: "\"v1\"".to_owned(),
        body: jwks_json(1, &[("k1", &k1)]),
    });

    let policy = serde_json::to_vec(&json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "allowed_principal_kinds": ["service"],
        "jwks_uri": server.url,
        "tls_ca_pem": server.ca_pem,
        "max_jwks_bytes": 4096,
        "jwks_refresh_interval_secs": 300,
        "jwks_hard_ttl_secs": 300,
        "unknown_kid_refresh_cooldown_secs": 30
    }))
    .expect("policy json");

    let mut handle: u64 = 0;
    assert_eq!(
        unsafe { nddev_auth_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) },
        NDDEV_AUTH_STATUS_OK
    );

    let tok_k1 = sign_live_token("k1", &k1);
    let tok_k2 = sign_live_token("k2", &k2);

    // Wait for initial HTTPS fetch using explicit rustls + aws-lc-rs to populate snapshot.
    assert!(
        wait_until(Duration::from_secs(5), || {
            verify_once(handle, &tok_k1).0 == NDDEV_AUTH_STATUS_OK
        }),
        "initial HTTPS JWKS fetch should succeed"
    );

    // Trigger explicit refresh -> server sees If-None-Match: "v1" and responds 304 Not Modified.
    let prev_nm = server.not_modified_hits.load(Ordering::SeqCst);
    assert_eq!(nddev_auth_v1_refresh(handle), NDDEV_AUTH_STATUS_OK);
    assert!(
        wait_until(Duration::from_secs(3), || {
            server.not_modified_hits.load(Ordering::SeqCst) > prev_nm
        }),
        "refresh should send ETag and receive 304 Not Modified"
    );

    // Key rotation N+1 (generation 2: k1 + k2).
    // Unknown k2 fails immediately and triggers a rate-limited background refresh.
    server.set_response(MockResponse::Ok {
        etag: "\"v2\"".to_owned(),
        body: jwks_json(2, &[("k1", &k1), ("k2", &k2)]),
    });
    assert_eq!(
        verify_once(handle, &tok_k2).0,
        NDDEV_AUTH_STATUS_INVALID_TOKEN
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            verify_once(handle, &tok_k2).0 == NDDEV_AUTH_STATUS_OK
        }),
        "rotated k2 token should verify after background refresh"
    );

    // Conflicting generation (same generation=2 with different key material) must be rejected
    // without clobbering the active valid snapshot.
    let hits_before = server.hits.load(Ordering::SeqCst);
    server.set_response(MockResponse::Ok {
        etag: "\"v2-conflict\"".to_owned(),
        body: jwks_json(2, &[("k_bad", &k_bad)]),
    });
    assert_eq!(nddev_auth_v1_refresh(handle), NDDEV_AUTH_STATUS_OK);
    assert!(wait_until(Duration::from_secs(3), || {
        server.hits.load(Ordering::SeqCst) > hits_before
    }));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(verify_once(handle, &tok_k2).0, NDDEV_AUTH_STATUS_OK);

    // 302 Redirect must NOT be followed and must NOT overwrite valid snapshot.
    let hits_before = server.hits.load(Ordering::SeqCst);
    server.set_response(MockResponse::Redirect {
        location: "https://127.0.0.1/other".to_owned(),
    });
    assert_eq!(nddev_auth_v1_refresh(handle), NDDEV_AUTH_STATUS_OK);
    assert!(wait_until(Duration::from_secs(3), || {
        server.hits.load(Ordering::SeqCst) > hits_before
    }));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(verify_once(handle, &tok_k2).0, NDDEV_AUTH_STATUS_OK);

    // Oversized JWKS body (> max_jwks_bytes=4096) must be aborted without overwriting snapshot.
    let hits_before = server.hits.load(Ordering::SeqCst);
    server.set_response(MockResponse::Oversized { size: 16_384 });
    assert_eq!(nddev_auth_v1_refresh(handle), NDDEV_AUTH_STATUS_OK);
    assert!(wait_until(Duration::from_secs(3), || {
        server.hits.load(Ordering::SeqCst) > hits_before
    }));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(verify_once(handle, &tok_k2).0, NDDEV_AUTH_STATUS_OK);

    // Clean close joins the worker thread when last URI handle closes.
    assert_eq!(nddev_auth_v1_close(handle), NDDEV_AUTH_STATUS_OK);

    // Now test hard-TTL expiry cutoff & clean worker re-initialization on a second open/close cycle!
    server.set_response(MockResponse::Ok {
        etag: "\"v1-short\"".to_owned(),
        body: jwks_json(1, &[("k1", &k1)]),
    });
    let short_policy = serde_json::to_vec(&json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "allowed_principal_kinds": ["service"],
        "jwks_uri": server.url,
        "tls_ca_pem": server.ca_pem,
        "jwks_refresh_interval_secs": 1,
        "jwks_hard_ttl_secs": 1
    }))
    .expect("short policy");

    let mut handle2: u64 = 0;
    assert_eq!(
        unsafe { nddev_auth_v1_open(short_policy.as_ptr(), short_policy.len(), &raw mut handle2) },
        NDDEV_AUTH_STATUS_OK
    );
    assert!(wait_until(Duration::from_secs(5), || {
        verify_once(handle2, &tok_k1).0 == NDDEV_AUTH_STATUS_OK
    }));

    // Simulate outage: server returns 503; freshness must NOT be extended on error.
    server.set_response(MockResponse::ServerError);
    assert!(
        wait_until(Duration::from_secs(3), || {
            verify_once(handle2, &tok_k1).0 == NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE
        }),
        "hard-expired cache during server outage must return KEYSET_UNAVAILABLE"
    );

    assert_eq!(nddev_auth_v1_close(handle2), NDDEV_AUTH_STATUS_OK);
    server.stop();
}

fn open_with(server: &LocalHttpsJwksServer) -> u64 {
    let policy = json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "allowed_principal_kinds": ["service"],
        "jwks_uri": server.url,
        "tls_ca_pem": server.ca_pem,
    })
    .to_string();
    let mut handle = 0;
    let status = unsafe { nddev_auth_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) };
    assert_eq!(status, NDDEV_AUTH_STATUS_OK);
    handle
}

/// Sends tokens without a pause and returns how many requests reached the server meanwhile.
fn requests_during_a_flood(server: &LocalHttpsJwksServer, handle: u64, token: &str, status: i32) -> usize {
    let before = server.hits.load(Ordering::SeqCst);
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        assert_eq!(verify_once(handle, token).0, status);
        thread::sleep(Duration::from_millis(1));
    }
    server.hits.load(Ordering::SeqCst) - before
}

#[test]
fn a_flood_of_tokens_does_not_become_a_flood_of_downloads() {
    let known = SigningKey::from_bytes(&[0x11u8; 32]);
    let stranger = SigningKey::from_bytes(&[0x44u8; 32]);
    let good = sign_live_token("k1", &known);
    let unknown = sign_live_token("invented", &stranger);

    // No keys, and the server is down: only the background task tries, with pauses of 1, 2,
    // 4, ... seconds.
    let mut server = LocalHttpsJwksServer::start(MockResponse::ServerError);
    let handle = open_with(&server);
    let status = NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE;
    let requests = requests_during_a_flood(&server, handle, &good, status);
    assert!((1..=2).contains(&requests), "{requests} requests in two seconds");

    // The server is back: the background task finds the keys without any token.
    server.set_response(MockResponse::Ok {
        etag: "\"v1\"".to_owned(),
        body: jwks_json(1, &[("k1", &known)]),
    });
    let before = server.hits.load(Ordering::SeqCst);
    assert!(wait_until(Duration::from_secs(10), || server.hits.load(Ordering::SeqCst) > before));
    assert!(wait_until(Duration::from_secs(2), || {
        verify_once(handle, &good).0 == NDDEV_AUTH_STATUS_OK
    }));

    // An unknown key id starts one download. It fails, and more tokens do not start another.
    server.set_response(MockResponse::ServerError);
    let status = NDDEV_AUTH_STATUS_INVALID_TOKEN;
    let requests = requests_during_a_flood(&server, handle, &unknown, status);
    assert_eq!(requests, 1, "requests in two seconds");
    assert_eq!(verify_once(handle, &good).0, NDDEV_AUTH_STATUS_OK, "the old keys stay in use");

    assert_eq!(nddev_auth_v1_close(handle), NDDEV_AUTH_STATUS_OK);
    server.stop();
}
