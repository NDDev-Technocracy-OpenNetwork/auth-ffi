//! Minimal Axum service verifying access tokens with `oxi-auth-verify`.
//!
//! Environment variables:
//! - `PORT`: listen port (default `8080`)
//! - `AUTH_ISSUER`: required exact `iss` value
//! - `AUTH_AUDIENCE`: required exact `aud` value
//! - `AUTH_JWKS_URL`: required JWKS URL (`https://...`, or `http://` on loopback)
//! - `AUTH_CA_CERT`: optional PEM file path or inline PEM root CA bundle
//! - `AUTH_ME_URL`: optional auth-server `/me` URL for live revocation checks

#![forbid(unsafe_code)]

use std::error::Error;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{FromRef, State};
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::{Json, Router};
use oxi_auth_verify::{
    AccessPolicy, LocalJwksPrincipal, PrincipalKind, TokenVerifier, bearer_token,
};
use reqwest::{Client, redirect};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use serde::Serialize;
use tokio::net::TcpListener;
use url::Url;

const DEFAULT_PORT: u16 = 8080;
const ME_CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
const ME_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug, Clone)]
struct Config {
    port: u16,
    issuer: String,
    audience: String,
    jwks_url: String,
    ca_cert: Option<String>,
    me_url: Option<String>,
}

impl Config {
    fn from_env() -> Result<Self, String> {
        Self::from_lookup(|key| std::env::var(key).ok())
    }

    fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, String> {
        let port = match non_empty(lookup("PORT")) {
            Some(raw) => raw
                .parse::<u16>()
                .map_err(|err| format!("invalid PORT {raw:?}: {err}"))?,
            None => DEFAULT_PORT,
        };
        let issuer = required(&lookup, "AUTH_ISSUER")?;
        let audience = required(&lookup, "AUTH_AUDIENCE")?;
        let jwks_url = required(&lookup, "AUTH_JWKS_URL")?;
        let ca_cert = non_empty(lookup("AUTH_CA_CERT"));
        let me_url = non_empty(lookup("AUTH_ME_URL"));
        Ok(Self {
            port,
            issuer,
            audience,
            jwks_url,
            ca_cert,
            me_url,
        })
    }
}

fn non_empty(value: Option<String>) -> Option<String> {
    value.and_then(|raw| {
        let trimmed = raw.trim();
        (!trimmed.is_empty()).then(|| trimmed.to_owned())
    })
}

fn required(lookup: &impl Fn(&str) -> Option<String>, name: &str) -> Result<String, String> {
    non_empty(lookup(name)).ok_or_else(|| format!("missing required environment variable {name}"))
}

#[derive(Clone)]
struct AppState {
    verifier: TokenVerifier,
    me: Option<Arc<MeClient>>,
}

impl FromRef<AppState> for TokenVerifier {
    fn from_ref(state: &AppState) -> Self {
        state.verifier.clone()
    }
}

struct MeClient {
    client: Client,
    url: Url,
}

impl MeClient {
    fn new(raw_url: &str, ca_pem: Option<&[u8]>) -> Result<Self, Box<dyn Error>> {
        let url = Url::parse(raw_url)?;
        if !is_allowed_url(&url) {
            return Err("AUTH_ME_URL must use https, except on loopback".into());
        }
        let roots = match ca_pem {
            Some(pem) => parse_ca_pem(pem)?,
            None => RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        };
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .connect_timeout(ME_CONNECT_TIMEOUT)
            .timeout(ME_TIMEOUT)
            .user_agent(concat!("oxi-auth-verify-rust-example/", env!("CARGO_PKG_VERSION")))
            .build()?;
        Ok(Self { client, url })
    }

    async fn check(&self, token: &str) -> Result<(), (StatusCode, &'static str)> {
        let Ok(response) = self
            .client
            .get(self.url.as_str())
            .bearer_auth(token)
            .send()
            .await
        else {
            return Err((StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable"));
        };
        match response.status() {
            StatusCode::OK => Ok(()),
            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN => {
                Err((StatusCode::UNAUTHORIZED, "invalid_token"))
            }
            _ => Err((StatusCode::SERVICE_UNAVAILABLE, "auth_unavailable")),
        }
    }
}

#[derive(Debug, Serialize)]
struct ProtectedResponse {
    sub: String,
    tenant_id: String,
    place_id: Option<String>,
    principal_kind: PrincipalKind,
}

#[derive(Debug, Serialize)]
struct ErrorResponse {
    error: &'static str,
}

fn load_ca_pem(spec: &str) -> Result<Vec<u8>, Box<dyn Error>> {
    if spec.trim_start().starts_with("-----BEGIN ") {
        Ok(spec.as_bytes().to_vec())
    } else {
        Ok(std::fs::read(spec)?)
    }
}

fn parse_ca_pem(ca_pem: &[u8]) -> Result<RootCertStore, Box<dyn Error>> {
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;
    for cert_res in CertificateDer::pem_slice_iter(ca_pem) {
        roots.add(cert_res?)?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err("AUTH_CA_CERT contains no PEM certificates".into());
    }
    Ok(roots)
}

fn is_allowed_url(address: &Url) -> bool {
    let host = address.host_str().unwrap_or_default();
    let is_local = host == "localhost"
        || host
            .trim_matches(['[', ']'])
            .parse::<IpAddr>()
            .is_ok_and(|ip| ip.is_loopback());
    !host.is_empty()
        && address.username().is_empty()
        && address.password().is_none()
        && (address.scheme() == "https" || address.scheme() == "http" && is_local)
}

fn build_app(config: &Config) -> Result<Router, Box<dyn Error>> {
    let policy = AccessPolicy::new(&config.issuer, &config.audience, &PrincipalKind::ALL)?;
    let ca_pem = config.ca_cert.as_deref().map(load_ca_pem).transpose()?;
    let verifier = match ca_pem.as_deref() {
        Some(pem) => TokenVerifier::with_ca_pem(&config.jwks_url, policy, pem)?,
        None => TokenVerifier::new(&config.jwks_url, policy)?,
    };
    let me = config
        .me_url
        .as_deref()
        .map(|url| MeClient::new(url, ca_pem.as_deref()).map(Arc::new))
        .transpose()?;

    Ok(Router::new()
        .route("/healthz", get(healthz))
        .route("/protected", get(protected))
        .with_state(AppState { verifier, me }))
}

async fn healthz() -> &'static str {
    "ok"
}

async fn protected(
    State(state): State<AppState>,
    headers: HeaderMap,
    LocalJwksPrincipal { claims }: LocalJwksPrincipal,
) -> Response {
    if let Some(me) = &state.me {
        let Ok(Some(token)) = bearer_token(&headers) else {
            return (
                StatusCode::UNAUTHORIZED,
                Json(ErrorResponse {
                    error: "invalid_token",
                }),
            )
                .into_response();
        };
        if let Err((status, code)) = me.check(token).await {
            return (status, Json(ErrorResponse { error: code })).into_response();
        }
    }
    (
        StatusCode::OK,
        Json(ProtectedResponse {
            sub: claims.sub,
            tenant_id: claims.tenant_id,
            place_id: claims.place_id,
            principal_kind: claims.principal_kind,
        }),
    )
        .into_response()
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    let config = Config::from_env().map_err(std::io::Error::other)?;
    let app = build_app(&config)?;
    let addr = SocketAddr::from(([0, 0, 0, 0], config.port));
    let listener = TcpListener::bind(addr).await?;
    eprintln!("listening on http://{addr}");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::sync::Mutex;
    use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
    use std::time::{SystemTime, UNIX_EPOCH};

    use aws_lc_rs::signature::{
        Ed25519KeyPair, KeyPair as _, ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair,
    };
    use axum::body::Body;
    use axum::http::Request;
    use base64::Engine as _;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use http_body_util::BodyExt;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::ServerConfig;
    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::sync::oneshot;
    use tokio_rustls::TlsAcceptor;
    use tower::ServiceExt;

    use super::*;

    const ISSUER: &str = "https://issuer.example";
    const AUDIENCE: &str = "https://api.example";
    const TENANT_ID: &str = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01";
    const PLACE_ID: &str = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01";
    const SUB_PERSON: &str = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01";
    const JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

    struct MockAuthServer {
        jwks_url: String,
        me_url: String,
        ca_pem: String,
        jwks_body: Arc<Mutex<String>>,
        me_status: Arc<AtomicU16>,
        me_hits: Arc<AtomicUsize>,
        shutdown_tx: Option<oneshot::Sender<()>>,
        join: Option<std::thread::JoinHandle<()>>,
    }

    impl MockAuthServer {
        fn start(initial_jwks: String) -> Self {
            let mut ca_params = CertificateParams::default();
            ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
            let ca_key = KeyPair::generate().unwrap();
            let ca_cert = ca_params.self_signed(&ca_key).unwrap();
            let ca_pem = ca_cert.pem();

            let leaf_params =
                CertificateParams::new(vec!["localhost".to_owned(), "127.0.0.1".to_owned()])
                    .unwrap();
            let leaf_key = KeyPair::generate().unwrap();
            let leaf_cert = leaf_params
                .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
                .unwrap();

            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_cfg = ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(&[&rustls::version::TLS13])
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(
                    vec![leaf_cert.der().clone()],
                    rustls_pki_types::PrivateKeyDer::try_from(leaf_key.serialize_der()).unwrap(),
                )
                .unwrap();
            let acceptor = TlsAcceptor::from(Arc::new(server_cfg));

            let jwks_body = Arc::new(Mutex::new(initial_jwks));
            let me_status = Arc::new(AtomicU16::new(200));
            let me_hits = Arc::new(AtomicUsize::new(0));
            let (addr_tx, addr_rx) = std::sync::mpsc::sync_channel(1);
            let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();

            let jwks_ref = Arc::clone(&jwks_body);
            let me_status_ref = Arc::clone(&me_status);
            let me_hits_ref = Arc::clone(&me_hits);

            let join = std::thread::spawn(move || {
                let rt = tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap();
                rt.block_on(async move {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    let addr = listener.local_addr().unwrap();
                    addr_tx.send(addr).unwrap();
                    loop {
                        tokio::select! {
                            biased;
                            _ = &mut shutdown_rx => break,
                            accepted = listener.accept() => {
                                let Ok((stream, _)) = accepted else { break; };
                                let acceptor = acceptor.clone();
                                let jwks_ref = Arc::clone(&jwks_ref);
                                let me_status_ref = Arc::clone(&me_status_ref);
                                let me_hits_ref = Arc::clone(&me_hits_ref);
                                tokio::spawn(async move {
                                    let Ok(mut tls) = acceptor.accept(stream).await else { return; };
                                    let mut buf = [0u8; 8192];
                                    let Ok(n) = tls.read(&mut buf).await else { return; };
                                    if n == 0 {
                                        return;
                                    }
                                    let head = String::from_utf8_lossy(&buf[..n]);
                                    let wire = if head.starts_with("GET /jwks.json ") {
                                        let body = jwks_ref.lock().unwrap().clone();
                                        format!(
                                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(),
                                            body
                                        )
                                    } else if head.starts_with("GET /me ") {
                                        me_hits_ref.fetch_add(1, Ordering::SeqCst);
                                        let code = me_status_ref.load(Ordering::SeqCst);
                                        let (reason, body) = match code {
                                            200 => ("OK", r#"{"active":true}"#),
                                            401 => ("Unauthorized", r#"{"error":"revoked"}"#),
                                            _ => ("Internal Server Error", r#"{"error":"boom"}"#),
                                        };
                                        format!(
                                            "HTTP/1.1 {code} {reason}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                                            body.len(),
                                            body
                                        )
                                    } else {
                                        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                                    };
                                    let _ = tls.write_all(wire.as_bytes()).await;
                                    let _ = tls.shutdown().await;
                                });
                            }
                        }
                    }
                });
            });

            let addr = addr_rx.recv().unwrap();
            Self {
                jwks_url: format!("https://localhost:{}/jwks.json", addr.port()),
                me_url: format!("https://localhost:{}/me", addr.port()),
                ca_pem,
                jwks_body,
                me_status,
                me_hits,
                shutdown_tx: Some(shutdown_tx),
                join: Some(join),
            }
        }

        fn set_jwks(&self, body: String) {
            *self.jwks_body.lock().unwrap() = body;
        }
    }

    impl Drop for MockAuthServer {
        fn drop(&mut self) {
            if let Some(tx) = self.shutdown_tx.take() {
                let _ = tx.send(());
            }
            if let Some(join) = self.join.take() {
                let _ = join.join();
            }
        }
    }

    fn now_secs() -> i64 {
        i64::try_from(
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_secs(),
        )
        .unwrap()
    }

    fn ed25519_jwk(kid: &str, kp: &Ed25519KeyPair) -> Value {
        json!({
            "kty": "OKP",
            "crv": "Ed25519",
            "alg": "EdDSA",
            "use": "sig",
            "key_ops": ["verify"],
            "kid": kid,
            "x": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()),
        })
    }

    fn mldsa_jwk(kid: &str, alg: &str, kp: &PqdsaKeyPair) -> Value {
        json!({
            "kty": "AKP",
            "alg": alg,
            "use": "sig",
            "key_ops": ["verify"],
            "kid": kid,
            "pub": URL_SAFE_NO_PAD.encode(kp.public_key().as_ref()),
        })
    }

    fn interactive_payload(jkt: Option<&str>) -> Value {
        let now = now_secs();
        let mut obj = json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": SUB_PERSON,
            "client_id": "web",
            "jti": "01a29c49-73a1-711e-b277-d8afbb4b2522",
            "token_use": "access",
            "principal_kind": "interactive",
            "tenant_id": TENANT_ID,
            "place_id": PLACE_ID,
            "sid": "session-1",
            "membership_ver": 1,
            "auth_time": now - 60,
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 600,
        });
        if let Some(thumbprint) = jkt {
            obj["cnf"] = json!({ "jkt": thumbprint });
        }
        obj
    }

    fn service_payload() -> Value {
        let now = now_secs();
        json!({
            "iss": ISSUER,
            "aud": AUDIENCE,
            "sub": "service:worker",
            "client_id": "worker",
            "jti": "01a29c49-73a1-711e-b277-d8afbb4b2523",
            "token_use": "access",
            "principal_kind": "service",
            "tenant_id": TENANT_ID,
            "scopes": ["jobs:run"],
            "iat": now - 5,
            "nbf": now - 5,
            "exp": now + 600,
        })
    }

    fn sign_ed25519(kid: &str, kp: &Ed25519KeyPair, payload: &Value) -> String {
        let header = format!(r#"{{"alg":"EdDSA","typ":"at+jwt","kid":"{kid}"}}"#);
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap()),
        );
        let sig = kp.sign(signing_input.as_bytes());
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(sig.as_ref()))
    }

    fn sign_mldsa(kid: &str, alg: &str, kp: &PqdsaKeyPair, payload: &Value) -> String {
        let header = format!(r#"{{"alg":"{alg}","typ":"at+jwt","kid":"{kid}"}}"#);
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.as_bytes()),
            URL_SAFE_NO_PAD.encode(serde_json::to_vec(payload).unwrap()),
        );
        let mut sig = vec![0u8; kp.algorithm().signature_len()];
        let len = kp.sign(signing_input.as_bytes(), &mut sig).unwrap();
        sig.truncate(len);
        format!("{signing_input}.{}", URL_SAFE_NO_PAD.encode(&sig))
    }

    async fn call(app: &Router, path: &str, auth: Option<&str>) -> (StatusCode, String) {
        let mut builder = Request::get(path);
        if let Some(value) = auth {
            builder = builder.header("authorization", value);
        }
        let response = app
            .clone()
            .oneshot(builder.body(Body::empty()).unwrap())
            .await
            .unwrap();
        let status = response.status();
        let bytes = response.into_body().collect().await.unwrap().to_bytes();
        (status, String::from_utf8(bytes.to_vec()).unwrap())
    }

    #[test]
    fn config_parses_six_env_contract() {
        let env = HashMap::from([
            ("PORT", "9090"),
            ("AUTH_ISSUER", ISSUER),
            ("AUTH_AUDIENCE", AUDIENCE),
            (
                "AUTH_JWKS_URL",
                "https://issuer.example/.well-known/jwks.json",
            ),
            ("AUTH_CA_CERT", "/etc/ssl/certs/ca.pem"),
            ("AUTH_ME_URL", "https://issuer.example/me"),
        ]);
        let cfg = Config::from_lookup(|k| env.get(k).map(|v| (*v).to_owned())).unwrap();
        assert_eq!(cfg.port, 9090);
        assert_eq!(cfg.issuer, ISSUER);
        assert_eq!(cfg.audience, AUDIENCE);
        assert_eq!(cfg.jwks_url, "https://issuer.example/.well-known/jwks.json");
        assert_eq!(cfg.ca_cert.as_deref(), Some("/etc/ssl/certs/ca.pem"));
        assert_eq!(cfg.me_url.as_deref(), Some("https://issuer.example/me"));

        // Optional vars default cleanly when omitted or blank.
        let minimal = HashMap::from([
            ("AUTH_ISSUER", ISSUER),
            ("AUTH_AUDIENCE", AUDIENCE),
            (
                "AUTH_JWKS_URL",
                "https://issuer.example/.well-known/jwks.json",
            ),
            ("AUTH_CA_CERT", "   "),
        ]);
        let cfg = Config::from_lookup(|k| minimal.get(k).map(|v| (*v).to_owned())).unwrap();
        assert_eq!(cfg.port, DEFAULT_PORT);
        assert_eq!(cfg.ca_cert, None);
        assert_eq!(cfg.me_url, None);

        // Missing required vars fail fast.
        assert!(Config::from_lookup(|_| None).is_err());
    }

    #[tokio::test]
    async fn healthz_and_protected_verify_ed25519_mldsa_and_reject_dpop() {
        let ed = Ed25519KeyPair::from_seed_unchecked(&[0x11; 32]).unwrap();
        let ml44 = PqdsaKeyPair::generate(&ML_DSA_44_SIGNING).unwrap();
        let ml65 = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let jwks = json!({
            "generation": 1,
            "keys": [
                ed25519_jwk("ed-1", &ed),
                mldsa_jwk("ml44-1", "ML-DSA-44", &ml44),
                mldsa_jwk("ml65-1", "ML-DSA-65", &ml65),
            ]
        })
        .to_string();
        let server = MockAuthServer::start(jwks);

        // Pass `AUTH_CA_CERT` as a PEM file path.
        let ca_path = std::env::temp_dir().join(format!(
            "oxi-auth-verify-rust-example-ca-{}.pem",
            std::process::id()
        ));
        std::fs::write(&ca_path, &server.ca_pem).unwrap();

        let app = build_app(&Config {
            port: DEFAULT_PORT,
            issuer: ISSUER.to_owned(),
            audience: AUDIENCE.to_owned(),
            jwks_url: server.jwks_url.clone(),
            ca_cert: Some(ca_path.to_string_lossy().into_owned()),
            me_url: None,
        })
        .unwrap();
        let _ = std::fs::remove_file(&ca_path);

        let (status, body) = call(&app, "/healthz", None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(body, "ok");

        // Interactive tokens signed with Ed25519, ML-DSA-44, and ML-DSA-65 all succeed.
        for token in [
            sign_ed25519("ed-1", &ed, &interactive_payload(None)),
            sign_mldsa("ml44-1", "ML-DSA-44", &ml44, &interactive_payload(None)),
            sign_mldsa("ml65-1", "ML-DSA-65", &ml65, &interactive_payload(None)),
        ] {
            let (status, body) = call(&app, "/protected", Some(&format!("Bearer {token}"))).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            let parsed: Value = serde_json::from_str(&body).unwrap();
            assert_eq!(
                parsed,
                json!({
                    "sub": SUB_PERSON,
                    "tenant_id": TENANT_ID,
                    "place_id": PLACE_ID,
                    "principal_kind": "interactive",
                })
            );
        }

        // Service token without `place_id` succeeds with `"place_id": null`.
        let svc_token = sign_mldsa("ml65-1", "ML-DSA-65", &ml65, &service_payload());
        let (status, body) = call(&app, "/protected", Some(&format!("Bearer {svc_token}"))).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap(),
            json!({
                "sub": "service:worker",
                "tenant_id": TENANT_ID,
                "place_id": null,
                "principal_kind": "service",
            })
        );

        // DPoP-bound token presented as Bearer MUST be rejected with 401 JSON `{error}`.
        let dpop_token = sign_ed25519("ed-1", &ed, &interactive_payload(Some(JKT)));
        let (status, body) = call(&app, "/protected", Some(&format!("Bearer {dpop_token}"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["error"],
            "invalid_token"
        );

        // Missing Authorization header returns 401 JSON `{error}`.
        let (status, body) = call(&app, "/protected", None).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert!(serde_json::from_str::<Value>(&body).unwrap()["error"].is_string());
    }

    #[tokio::test]
    async fn optional_auth_me_url_enforces_live_revocation() {
        let ed = Ed25519KeyPair::from_seed_unchecked(&[0x22; 32]).unwrap();
        let jwks = json!({
            "generation": 1,
            "keys": [ed25519_jwk("ed-1", &ed)]
        })
        .to_string();
        let server = MockAuthServer::start(jwks);

        let app = build_app(&Config {
            port: DEFAULT_PORT,
            issuer: ISSUER.to_owned(),
            audience: AUDIENCE.to_owned(),
            jwks_url: server.jwks_url.clone(),
            ca_cert: Some(server.ca_pem.clone()),
            me_url: Some(server.me_url.clone()),
        })
        .unwrap();

        let token = sign_ed25519("ed-1", &ed, &interactive_payload(None));
        let auth = format!("Bearer {token}");

        // Active session -> 200.
        let (status, _) = call(&app, "/protected", Some(&auth)).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(server.me_hits.load(Ordering::SeqCst), 1);

        // Revoked session (`AUTH_ME_URL` returns 401) -> 401 JSON `{error}`.
        server.me_status.store(401, Ordering::SeqCst);
        let (status, body) = call(&app, "/protected", Some(&auth)).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["error"],
            "invalid_token"
        );
        assert_eq!(server.me_hits.load(Ordering::SeqCst), 2);

        // Upstream `/me` outage -> fail closed with 503.
        server.me_status.store(500, Ordering::SeqCst);
        let (status, body) = call(&app, "/protected", Some(&auth)).await;
        assert_eq!(status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(
            serde_json::from_str::<Value>(&body).unwrap()["error"],
            "auth_unavailable"
        );
        assert_eq!(server.me_hits.load(Ordering::SeqCst), 3);

        // DPoP-bound or malformed token is rejected locally without touching `AUTH_ME_URL`.
        let dpop = sign_ed25519("ed-1", &ed, &interactive_payload(Some(JKT)));
        let (status, _) = call(&app, "/protected", Some(&format!("Bearer {dpop}"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);
        assert_eq!(server.me_hits.load(Ordering::SeqCst), 3);
    }

    #[tokio::test]
    async fn protected_reloads_jwks_on_key_rotation_without_restart() {
        let k1 = Ed25519KeyPair::from_seed_unchecked(&[0x33; 32]).unwrap();
        let k2 = PqdsaKeyPair::generate(&ML_DSA_65_SIGNING).unwrap();
        let server = MockAuthServer::start(
            json!({
                "generation": 1,
                "keys": [ed25519_jwk("k1", &k1)]
            })
            .to_string(),
        );

        let app = build_app(&Config {
            port: DEFAULT_PORT,
            issuer: ISSUER.to_owned(),
            audience: AUDIENCE.to_owned(),
            jwks_url: server.jwks_url.clone(),
            ca_cert: Some(server.ca_pem.clone()),
            me_url: None,
        })
        .unwrap();

        // Phase 1: k1 works immediately over real TLS 1.3.
        let tok1 = sign_ed25519("k1", &k1, &interactive_payload(None));
        let (status, _) = call(&app, "/protected", Some(&format!("Bearer {tok1}"))).await;
        assert_eq!(status, StatusCode::OK);

        // Phase 2: issuer publishes generation 2 with new ML-DSA-65 key `k2`.
        server.set_jwks(
            json!({
                "generation": 2,
                "keys": [
                    ed25519_jwk("k1", &k1),
                    mldsa_jwk("k2", "ML-DSA-65", &k2),
                ]
            })
            .to_string(),
        );

        // Advance Tokio's clock past the 30s unknown-kid refresh cooldown, then resume real time
        // so the background TLS 1.3 fetch completes without auto-tripping its 5s timeout.
        tokio::time::pause();
        tokio::time::advance(Duration::from_secs(31)).await;
        tokio::time::resume();

        let tok2 = sign_mldsa("k2", "ML-DSA-65", &k2, &interactive_payload(None));
        let (status, _) = call(&app, "/protected", Some(&format!("Bearer {tok2}"))).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED);

        // Wait briefly for the background TLS 1.3 fetch from the live mock server to finish.
        let mut accepted = false;
        for _ in 0..40 {
            tokio::time::sleep(Duration::from_millis(25)).await;
            let (status, _) = call(&app, "/protected", Some(&format!("Bearer {tok2}"))).await;
            if status == StatusCode::OK {
                accepted = true;
                break;
            }
        }
        assert!(
            accepted,
            "service did not pick up rotated key k2 without restart"
        );
    }
}
