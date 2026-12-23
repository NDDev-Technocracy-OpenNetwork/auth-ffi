//! One download from a real HTTP/HTTPS server on this machine.

use axum::Router;
use axum::http::header::LOCATION;
use axum::routing::get;
use tokio::net::TcpListener;

use super::*;

async fn serve(app: Router) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await });
    address
}

#[tokio::test]
async fn only_a_complete_answer_of_the_right_address_counts() {
    let app = Router::new()
        .route("/keys", get(|| async { "{}" }))
        .route("/longest", get(|| async { vec![b' '; MAX_KEY_SET_BYTES] }))
        .route(
            "/longer",
            get(|| async { vec![b' '; MAX_KEY_SET_BYTES + 1] }),
        )
        .route(
            "/moved",
            get(|| async { (StatusCode::FOUND, [(LOCATION, "/keys")]) }),
        )
        .route("/broken", get(|| async { StatusCode::BAD_GATEWAY }))
        .route("/empty", get(|| async { StatusCode::NO_CONTENT }));
    let server = serve(app).await;
    let fetch = async |path: &str| {
        let source = HttpFetch::new(&format!("{server}{path}")).unwrap();
        source.fetch().await.map_err(|error| error.to_string())
    };

    assert_eq!(fetch("/keys").await.unwrap(), b"{}");
    assert_eq!(fetch("/longest").await.unwrap().len(), MAX_KEY_SET_BYTES);
    for (path, problem) in [
        ("/longer", "longer than a key set"),
        ("/moved", "302"),
        ("/broken", "502"),
        ("/empty", "204"),
    ] {
        let error = fetch(path).await.unwrap_err();
        assert!(error.contains(problem), "{path}: {error}");
    }
}

#[tokio::test]
#[allow(clippy::too_many_lines)]
async fn redirects_giant_bodies_and_server_errors_are_rejected_without_reading_unbounded_data() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let target_hits = Arc::new(AtomicUsize::new(0));
    let hits_for_target = Arc::clone(&target_hits);

    let app = Router::new()
        .route(
            "/secret-target",
            get(move || {
                let hits = Arc::clone(&hits_for_target);
                async move {
                    hits.fetch_add(1, Ordering::Relaxed);
                    "{}"
                }
            }),
        )
        .route(
            "/r301",
            get(|| async {
                (
                    StatusCode::MOVED_PERMANENTLY,
                    [(LOCATION, "/secret-target")],
                )
            }),
        )
        .route(
            "/r302",
            get(|| async { (StatusCode::FOUND, [(LOCATION, "/secret-target")]) }),
        )
        .route(
            "/r303",
            get(|| async { (StatusCode::SEE_OTHER, [(LOCATION, "/secret-target")]) }),
        )
        .route(
            "/r307",
            get(|| async {
                (
                    StatusCode::TEMPORARY_REDIRECT,
                    [(LOCATION, "/secret-target")],
                )
            }),
        )
        .route(
            "/r308",
            get(|| async {
                (
                    StatusCode::PERMANENT_REDIRECT,
                    [(LOCATION, "/secret-target")],
                )
            }),
        )
        .route("/e500", get(|| async { StatusCode::INTERNAL_SERVER_ERROR }))
        .route("/e503", get(|| async { StatusCode::SERVICE_UNAVAILABLE }));

    let server = serve(app).await;
    for (path, expected) in [
        ("/r301", "301"),
        ("/r302", "302"),
        ("/r303", "303"),
        ("/r307", "307"),
        ("/r308", "308"),
        ("/e500", "500"),
        ("/e503", "503"),
    ] {
        let error = HttpFetch::new(&format!("{server}{path}"))
            .unwrap()
            .fetch()
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains(expected), "{path}: {error}");
    }
    assert_eq!(
        target_hits.load(Ordering::Relaxed),
        0,
        "redirect target must never be requested"
    );

    // Raw TCP server for giant Content-Length (headers only, zero body bytes sent so only an
    // early Content-Length check succeeds immediately), endless chunked streaming, and timeouts.
    let endless_chunks_sent = Arc::new(AtomicUsize::new(0));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let raw_addr = format!("http://{}", listener.local_addr().unwrap());
    let endless_counter = Arc::clone(&endless_chunks_sent);
    tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let endless_counter = Arc::clone(&endless_counter);
            tokio::spawn(async move {
                let mut req = [0u8; 1024];
                let n = stream.read(&mut req).await.unwrap_or(0);
                let head = String::from_utf8_lossy(&req[..n]);
                if head.starts_with("GET /giant-cl ") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2097152\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else if head.starts_with("GET /endless ") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let mut frame = b"10000\r\n".to_vec();
                    frame.extend(std::iter::repeat_n(b' ', 65_536));
                    frame.extend_from_slice(b"\r\n");
                    while stream.write_all(&frame).await.is_ok() {
                        endless_counter.fetch_add(1, Ordering::Relaxed);
                        tokio::task::yield_now().await;
                    }
                } else if head.starts_with("GET /silent ") {
                    tokio::time::sleep(Duration::from_secs(5)).await;
                } else if head.starts_with("GET /drops ") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    for _ in 0..40 {
                        if stream.write_all(b"1\r\n \r\n").await.is_err() {
                            return;
                        }
                        tokio::time::sleep(Duration::from_millis(50)).await;
                    }
                } else if head.starts_with("GET /stall-after-byte ") {
                    let _ = stream
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    tokio::time::sleep(Duration::from_millis(120)).await;
                    let _ = stream.write_all(b"1\r\n{\r\n").await;
                    tokio::time::sleep(Duration::from_secs(5)).await;
                }
            });
        }
    });

    for path in ["/giant-cl", "/endless"] {
        let started = std::time::Instant::now();
        let error = HttpFetch::new(&format!("{raw_addr}{path}"))
            .unwrap()
            .fetch()
            .await
            .unwrap_err()
            .to_string();
        assert!(error.contains("longer than a key set"), "{path}: {error}");
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{path}: did not reject immediately ({:?})",
            started.elapsed()
        );
    }
    for path in ["/silent", "/drops", "/stall-after-byte"] {
        let started = std::time::Instant::now();
        let error =
            HttpFetch::with_timeout(&format!("{raw_addr}{path}"), Duration::from_millis(250))
                .unwrap()
                .fetch()
                .await
                .unwrap_err()
                .to_string();
        assert!(
            started.elapsed() < Duration::from_secs(1),
            "{path}: took too long ({:?}): {error}",
            started.elapsed()
        );
    }
    assert!(
        endless_chunks_sent.load(Ordering::Relaxed) <= 64,
        "endless stream was not aborted early: {} chunks sent",
        endless_chunks_sent.load(Ordering::Relaxed)
    );
}

#[tokio::test]
async fn journal_learns_why_there_was_no_connection() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let error = HttpFetch::new(&address).unwrap().fetch().await.unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");
}

#[tokio::test]
async fn fetch_errors_omit_the_url_and_query_string() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = format!(
        "http://{}/.well-known/jwks.json?token=super-secret-query&sig=999",
        listener.local_addr().unwrap()
    );
    drop(listener);
    let error = HttpFetch::new(&address)
        .unwrap()
        .fetch()
        .await
        .unwrap_err()
        .to_string();
    assert!(error.contains("refused"), "{error}");
    for hidden in ["super-secret-query", "token=", "sig=", "jwks.json"] {
        assert!(!error.contains(hidden), "{hidden} leaked in: {error}");
    }
}

#[test]
fn plain_http_is_only_for_this_machine() {
    for good in [
        "https://issuer.example/.well-known/jwks.json",
        "https://issuer.example:8443/",
        "http://localhost:8085/jwks.json",
        "http://127.0.0.1/",
        "http://[::1]:8085/",
    ] {
        assert!(HttpFetch::new(good).is_ok(), "{good}");
    }
    for bad in [
        "http://issuer.example/jwks.json",
        "http://10.0.0.1/",
        "http://localhost.example/",
        "https://name:password@issuer.example/",
        "https://name@issuer.example/",
        "ftp://localhost/",
        "file:///etc/passwd",
        "issuer.example",
        "",
    ] {
        assert!(HttpFetch::new(bad).is_err(), "{bad}");
    }
}

#[test]
fn custom_ca_pem_rejects_empty_and_malformed_input() {
    for bad in [
        b"".as_slice(),
        b"not a pem certificate",
        b"-----BEGIN CERTIFICATE-----\n!!!invalid!!!\n-----END CERTIFICATE-----\n",
    ] {
        assert!(
            matches!(
                HttpFetch::with_ca_pem("https://localhost:8443/jwks.json", bad),
                Err(SetupError::TlsCa(_))
            ),
            "expected SetupError::TlsCa for {:?}",
            String::from_utf8_lossy(bad)
        );
    }
}

#[tokio::test]
async fn verifier_enforces_strict_tls13_with_pqc_kx_and_rejects_tls12() {
    use std::io::{Read, Write};
    use std::net::TcpListener as StdTcpListener;
    use std::sync::Mutex;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use rustls::{NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, StreamOwned};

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

    let spawn_tls = |versions: &[&'static rustls::SupportedProtocolVersion]| {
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
                    let _ = tls.write_all(
                        b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}",
                    );
                    let _ = tls.flush();
                }
            }
        });
        (port, negotiated_out)
    };

    // 1. TLS 1.2-only server MUST be rejected by the internal JWKS fetcher.
    let (port_12, negotiated_12) = spawn_tls(&[&rustls::version::TLS12]);
    let fetcher_12 = HttpFetch::with_ca_pem(
        &format!("https://localhost:{port_12}/jwks"),
        ca_pem.as_bytes(),
    )
    .unwrap();
    let res_12 = fetcher_12.fetch().await;
    assert!(
        res_12.is_err(),
        "verifier must reject TLS 1.2-only JWKS server, got: {res_12:?}"
    );
    assert!(negotiated_12.lock().unwrap().is_none());

    // 2. TLS 1.3 server MUST succeed with custom CA PEM and negotiate TLS 1.3 + X25519MLKEM768.
    let (port_13, negotiated_13) = spawn_tls(&[&rustls::version::TLS13]);
    let fetcher_13 = HttpFetch::with_ca_pem(
        &format!("https://localhost:{port_13}/jwks"),
        ca_pem.as_bytes(),
    )
    .unwrap();
    let body = fetcher_13.fetch().await.unwrap();
    assert_eq!(body, b"{}");
    assert_eq!(
        *negotiated_13.lock().unwrap(),
        Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)))
    );

    // 3. Default webpki roots MUST reject the self-signed test CA.
    let (port_untrusted, _) = spawn_tls(&[&rustls::version::TLS13]);
    let untrusted = HttpFetch::new(&format!("https://localhost:{port_untrusted}/jwks")).unwrap();
    assert!(untrusted.fetch().await.is_err());
}
