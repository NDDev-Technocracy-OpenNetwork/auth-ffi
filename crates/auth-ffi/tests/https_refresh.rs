use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ::aws_lc_rs::signature::{
    Ed25519KeyPair, KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair,
};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oxi_auth_verify::{
    OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN, OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE, OXI_AUTH_VERIFY_STATUS_OK,
    oxi_auth_verify_v1_close, oxi_auth_verify_v1_open, oxi_auth_verify_v1_refresh, oxi_auth_verify_v1_verify,
};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::crypto::aws_lc_rs as rustls_aws_lc_rs;
use rustls::{ServerConfig, SupportedProtocolVersion};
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
    fn start(initial: MockResponse) -> Self {
        Self::start_with_versions(initial, &[&rustls::version::TLS13])
    }

    #[allow(clippy::too_many_lines)]
    fn start_with_versions(
        initial: MockResponse,
        protocol_versions: &[&'static SupportedProtocolVersion],
    ) -> Self {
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

        let provider = Arc::new(rustls_aws_lc_rs::default_provider());
        let server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(protocol_versions)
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

fn jwks_json(generation: u64, keys: &[(&str, &Ed25519KeyPair)]) -> String {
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
                "x": URL_SAFE_NO_PAD.encode(sk.public_key().as_ref())
            })
        })
        .collect();
    json!({
        "generation": generation,
        "keys": arr
    })
    .to_string()
}

fn sign_live_token(kid: &str, sk: &Ed25519KeyPair) -> String {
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
    let s = URL_SAFE_NO_PAD.encode(sig.as_ref());
    format!("{input}.{s}")
}

fn sign_live_pqdsa_token(alg: &str, kid: &str, sk: &PqdsaKeyPair) -> String {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("clock")
        .as_secs() as i64;
    let hdr = format!(r#"{{"typ":"at+jwt","alg":"{alg}","kid":"{kid}"}}"#);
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
    let mut sig = vec![0u8; sk.algorithm().signature_len()];
    let len = sk.sign(input.as_bytes(), &mut sig).expect("pqdsa sign");
    sig.truncate(len);
    let s = URL_SAFE_NO_PAD.encode(&sig);
    format!("{input}.{s}")
}

fn verify_once(handle: u64, jwt: &str) -> (i32, Vec<u8>) {
    let mut out = vec![0u8; 4096];
    let mut written = 0usize;
    let st = unsafe {
        oxi_auth_verify_v1_verify(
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
    let k1 = Ed25519KeyPair::from_seed_unchecked(&[0x11u8; 32]).expect("k1");
    let k2 = Ed25519KeyPair::from_seed_unchecked(&[0x22u8; 32]).expect("k2");
    let k_bad = Ed25519KeyPair::from_seed_unchecked(&[0x33u8; 32]).expect("k_bad");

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
        unsafe { oxi_auth_verify_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) },
        OXI_AUTH_VERIFY_STATUS_OK
    );

    let tok_k1 = sign_live_token("k1", &k1);
    let tok_k2 = sign_live_token("k2", &k2);

    // Wait for initial HTTPS fetch using explicit rustls + aws-lc-rs to populate snapshot.
    assert!(
        wait_until(Duration::from_secs(5), || {
            verify_once(handle, &tok_k1).0 == OXI_AUTH_VERIFY_STATUS_OK
        }),
        "initial HTTPS JWKS fetch should succeed"
    );

    // Trigger explicit refresh -> server sees If-None-Match: "v1" and responds 304 Not Modified.
    let prev_nm = server.not_modified_hits.load(Ordering::SeqCst);
    assert_eq!(oxi_auth_verify_v1_refresh(handle), OXI_AUTH_VERIFY_STATUS_OK);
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
        OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN
    );
    assert!(
        wait_until(Duration::from_secs(5), || {
            verify_once(handle, &tok_k2).0 == OXI_AUTH_VERIFY_STATUS_OK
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
    assert_eq!(oxi_auth_verify_v1_refresh(handle), OXI_AUTH_VERIFY_STATUS_OK);
    assert!(wait_until(Duration::from_secs(3), || {
        server.hits.load(Ordering::SeqCst) > hits_before
    }));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(verify_once(handle, &tok_k2).0, OXI_AUTH_VERIFY_STATUS_OK);

    // 302 Redirect must NOT be followed and must NOT overwrite valid snapshot.
    let hits_before = server.hits.load(Ordering::SeqCst);
    server.set_response(MockResponse::Redirect {
        location: "https://127.0.0.1/other".to_owned(),
    });
    assert_eq!(oxi_auth_verify_v1_refresh(handle), OXI_AUTH_VERIFY_STATUS_OK);
    assert!(wait_until(Duration::from_secs(3), || {
        server.hits.load(Ordering::SeqCst) > hits_before
    }));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(verify_once(handle, &tok_k2).0, OXI_AUTH_VERIFY_STATUS_OK);

    // Oversized JWKS body (> max_jwks_bytes=4096) must be aborted without overwriting snapshot.
    let hits_before = server.hits.load(Ordering::SeqCst);
    server.set_response(MockResponse::Oversized { size: 16_384 });
    assert_eq!(oxi_auth_verify_v1_refresh(handle), OXI_AUTH_VERIFY_STATUS_OK);
    assert!(wait_until(Duration::from_secs(3), || {
        server.hits.load(Ordering::SeqCst) > hits_before
    }));
    thread::sleep(Duration::from_millis(50));
    assert_eq!(verify_once(handle, &tok_k2).0, OXI_AUTH_VERIFY_STATUS_OK);

    // Clean close joins the worker thread when last URI handle closes.
    assert_eq!(oxi_auth_verify_v1_close(handle), OXI_AUTH_VERIFY_STATUS_OK);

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
        unsafe { oxi_auth_verify_v1_open(short_policy.as_ptr(), short_policy.len(), &raw mut handle2) },
        OXI_AUTH_VERIFY_STATUS_OK
    );
    assert!(wait_until(Duration::from_secs(5), || {
        verify_once(handle2, &tok_k1).0 == OXI_AUTH_VERIFY_STATUS_OK
    }));

    // Simulate outage: server returns 503; freshness must NOT be extended on error.
    server.set_response(MockResponse::ServerError);
    assert!(
        wait_until(Duration::from_secs(3), || {
            verify_once(handle2, &tok_k1).0 == OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE
        }),
        "hard-expired cache during server outage must return KEYSET_UNAVAILABLE"
    );

    assert_eq!(oxi_auth_verify_v1_close(handle2), OXI_AUTH_VERIFY_STATUS_OK);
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
    let status = unsafe { oxi_auth_verify_v1_open(policy.as_ptr(), policy.len(), &raw mut handle) };
    assert_eq!(status, OXI_AUTH_VERIFY_STATUS_OK);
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
    let known = Ed25519KeyPair::from_seed_unchecked(&[0x11u8; 32]).expect("known");
    let stranger = Ed25519KeyPair::from_seed_unchecked(&[0x44u8; 32]).expect("stranger");
    let good = sign_live_token("k1", &known);
    let unknown = sign_live_token("invented", &stranger);

    // No keys, and the server is down: only the background task tries, with pauses of 1, 2,
    // 4, ... seconds.
    let mut server = LocalHttpsJwksServer::start(MockResponse::ServerError);
    let handle = open_with(&server);
    let status = OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE;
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
        verify_once(handle, &good).0 == OXI_AUTH_VERIFY_STATUS_OK
    }));

    // An unknown key id starts one download. It fails, and more tokens do not start another.
    server.set_response(MockResponse::ServerError);
    let status = OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN;
    let requests = requests_during_a_flood(&server, handle, &unknown, status);
    assert_eq!(requests, 1, "requests in two seconds");
    assert_eq!(verify_once(handle, &good).0, OXI_AUTH_VERIFY_STATUS_OK, "the old keys stay in use");

    assert_eq!(oxi_auth_verify_v1_close(handle), OXI_AUTH_VERIFY_STATUS_OK);
    server.stop();
}

/// Parses TLS `ClientHello` extensions `(supported_versions, supported_groups, key_share_groups)`.
fn parse_client_hello_extensions(record: &[u8]) -> (Vec<u16>, Vec<u16>, Vec<u16>) {
    assert!(record.len() >= 9 && record[0] == 0x16 && record[5] == 0x01, "expected TLS ClientHello");
    let mut pos = 9 + 2 + 32; // record(5) + handshake(4) + legacy_version(2) + random(32)
    let session_len = usize::from(record[pos]);
    pos += 1 + session_len;
    let cipher_len = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
    pos += 2 + cipher_len;
    let comp_len = usize::from(record[pos]);
    pos += 1 + comp_len;
    let ext_total = usize::from(u16::from_be_bytes([record[pos], record[pos + 1]]));
    pos += 2;
    let ext_end = pos + ext_total;
    assert!(ext_end <= record.len(), "truncated ClientHello extensions");

    let mut versions = Vec::new();
    let mut groups = Vec::new();
    let mut key_shares = Vec::new();
    while pos + 4 <= ext_end {
        let ext_type = u16::from_be_bytes([record[pos], record[pos + 1]]);
        let ext_len = usize::from(u16::from_be_bytes([record[pos + 2], record[pos + 3]]));
        pos += 4;
        let data = &record[pos..pos + ext_len];
        pos += ext_len;
        match ext_type {
            0x002b => {
                // supported_versions
                let list_len = usize::from(data[0]);
                for pair in data[1..=list_len].chunks_exact(2) {
                    versions.push(u16::from_be_bytes([pair[0], pair[1]]));
                }
            }
            0x000a => {
                // supported_groups
                let list_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                for pair in data[2..2 + list_len].chunks_exact(2) {
                    groups.push(u16::from_be_bytes([pair[0], pair[1]]));
                }
            }
            0x0033 => {
                // key_share
                let shares_len = usize::from(u16::from_be_bytes([data[0], data[1]]));
                let mut cur = 2;
                let end = 2 + shares_len;
                while cur + 4 <= end {
                    let group = u16::from_be_bytes([data[cur], data[cur + 1]]);
                    let key_len = usize::from(u16::from_be_bytes([data[cur + 2], data[cur + 3]]));
                    key_shares.push(group);
                    cur += 4 + key_len;
                }
            }
            _ => {}
        }
    }
    (versions, groups, key_shares)
}

fn capture_wire_client_hello() -> Vec<u8> {
    let (hello_tx, hello_rx) = std::sync::mpsc::sync_channel::<Vec<u8>>(1);
    let (port_tx, port_rx) = std::sync::mpsc::sync_channel::<u16>(1);
    let capture_thread = thread::spawn(move || {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind capture");
        port_tx
            .send(listener.local_addr().expect("addr").port())
            .expect("send port");
        if let Ok((mut stream, _)) = listener.accept() {
            let _ = stream.set_read_timeout(Some(Duration::from_secs(2)));
            let mut buf = vec![0u8; 8192];
            let mut total = 0usize;
            while total < 5 {
                let n = std::io::Read::read(&mut stream, &mut buf[total..]).unwrap_or(0);
                if n == 0 {
                    break;
                }
                total += n;
            }
            if total >= 5 {
                let record_len = usize::from(u16::from_be_bytes([buf[3], buf[4]]));
                let target = 5 + record_len;
                if buf.len() < target {
                    buf.resize(target, 0);
                }
                while total < target {
                    let n = std::io::Read::read(&mut stream, &mut buf[total..target]).unwrap_or(0);
                    if n == 0 {
                        break;
                    }
                    total += n;
                }
                buf.truncate(total);
            }
            let _ = hello_tx.send(buf);
        }
    });
    let capture_port = port_rx.recv().expect("capture port");
    let capture_policy = json!({
        "issuer": ISSUER,
        "audience": AUDIENCE,
        "allowed_principal_kinds": ["service"],
        "jwks_uri": format!("https://127.0.0.1:{capture_port}/jwks.json"),
    })
    .to_string();
    let mut capture_handle = 0u64;
    assert_eq!(
        unsafe {
            oxi_auth_verify_v1_open(
                capture_policy.as_ptr(),
                capture_policy.len(),
                &raw mut capture_handle,
            )
        },
        OXI_AUTH_VERIFY_STATUS_OK
    );
    let client_hello = hello_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("received ClientHello");
    assert_eq!(oxi_auth_verify_v1_close(capture_handle), OXI_AUTH_VERIFY_STATUS_OK);
    capture_thread.join().expect("capture thread");
    client_hello
}

#[test]
fn refuses_tls_1_2_only_server_and_offers_tls_1_3_with_x25519mlkem768() {
    let ed = Ed25519KeyPair::from_seed_unchecked(&[0x11u8; 32]).expect("ed25519");
    let ml44 = PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &[0x22u8; 32]).expect("mldsa44");
    let ml65 = PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[0x33u8; 32]).expect("mldsa65");

    // 1. A TLS 1.2-only server must be refused and never populate keys.
    let mut tls12_server = LocalHttpsJwksServer::start_with_versions(
        MockResponse::Ok {
            etag: "\"tls12\"".to_owned(),
            body: jwks_json(1, &[("k1", &ed)]),
        },
        &[&rustls::version::TLS12],
    );
    let handle_12 = open_with(&tls12_server);
    let tok_ed = sign_live_token("k1", &ed);
    thread::sleep(Duration::from_millis(600));
    assert_eq!(
        verify_once(handle_12, &tok_ed).0,
        OXI_AUTH_VERIFY_STATUS_KEYSET_UNAVAILABLE,
        "TLS 1.2-only JWKS server must never be accepted"
    );
    assert_eq!(
        tls12_server.hits.load(Ordering::SeqCst),
        0,
        "HTTP request must never reach a TLS 1.2-only server"
    );
    assert_eq!(oxi_auth_verify_v1_close(handle_12), OXI_AUTH_VERIFY_STATUS_OK);
    tls12_server.stop();

    // 2. Capture the wire ClientHello and prove TLS 1.3 only + X25519MLKEM768 (0x11ec).
    let client_hello = capture_wire_client_hello();
    let (versions, groups, key_shares) = parse_client_hello_extensions(&client_hello);
    assert_eq!(versions, vec![0x0304], "client must advertise ONLY TLS 1.3");
    assert_eq!(
        groups.first().copied(),
        Some(0x11ec),
        "X25519MLKEM768 (0x11ec) must be the preferred named group"
    );
    assert_eq!(
        key_shares.first().copied(),
        Some(0x11ec),
        "X25519MLKEM768 (0x11ec) must be offered in key_share"
    );

    // 3. A TLS 1.3 server delivering a mixed EdDSA + ML-DSA-44 + ML-DSA-65 JWKS works end to end.
    let mixed_jwks = json!({
        "generation": 1,
        "keys": [
            {"kty": "OKP", "crv": "Ed25519", "kid": "k1", "use": "sig", "alg": "EdDSA", "key_ops": ["verify"], "x": URL_SAFE_NO_PAD.encode(ed.public_key().as_ref())},
            {"kty": "AKP", "kid": "ml44-1", "use": "sig", "alg": "ML-DSA-44", "key_ops": ["verify"], "pub": URL_SAFE_NO_PAD.encode(ml44.public_key().as_ref())},
            {"kty": "AKP", "kid": "ml65-1", "use": "sig", "alg": "ML-DSA-65", "key_ops": ["verify"], "pub": URL_SAFE_NO_PAD.encode(ml65.public_key().as_ref())}
        ]
    })
    .to_string();
    let mut tls13_server = LocalHttpsJwksServer::start(MockResponse::Ok {
        etag: "\"pqc\"".to_owned(),
        body: mixed_jwks,
    });
    let handle_13 = open_with(&tls13_server);
    let tok_ml44 = sign_live_pqdsa_token("ML-DSA-44", "ml44-1", &ml44);
    let tok_ml65 = sign_live_pqdsa_token("ML-DSA-65", "ml65-1", &ml65);
    assert!(wait_until(Duration::from_secs(5), || {
        verify_once(handle_13, &tok_ed).0 == OXI_AUTH_VERIFY_STATUS_OK
            && verify_once(handle_13, &tok_ml44).0 == OXI_AUTH_VERIFY_STATUS_OK
            && verify_once(handle_13, &tok_ml65).0 == OXI_AUTH_VERIFY_STATUS_OK
    }));
    assert_eq!(oxi_auth_verify_v1_close(handle_13), OXI_AUTH_VERIFY_STATUS_OK);
    tls13_server.stop();
}
