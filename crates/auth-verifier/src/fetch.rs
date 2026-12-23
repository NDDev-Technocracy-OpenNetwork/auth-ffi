//! Downloading the key set over strict TLS 1.3 with `X25519MLKEM768`.

use std::error::Error;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use reqwest::{Client, StatusCode, redirect};
use rustls::RootCertStore;
use rustls_pki_types::CertificateDer;
use rustls_pki_types::pem::PemObject;
use thiserror::Error;
use url::Url;

/// Rule S1 of the contract.
const MAX_KEY_SET_BYTES: usize = 262_144;
/// Longest wait to establish a TCP/TLS connection for a key set download.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
/// Longest wait for one complete key set download (connect, headers, and body).
const FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// The verifier cannot be built.
#[non_exhaustive]
#[derive(Debug, Error)]
pub enum SetupError {
    /// The JWKS URL is malformed, contains credentials, or uses plain `http` outside loopback.
    #[error("the address of the keys must use https, except on this machine")]
    Address,
    /// Custom TLS CA PEM could not be read or contains no valid certificates.
    #[error("invalid TLS CA certificate: {0}")]
    TlsCa(String),
    /// The TLS or HTTP client could not be constructed.
    #[error("the HTTP client cannot be built: {0}")]
    Client(String),
}

/// Why a download failed, for the journal.
#[derive(Debug, Error)]
#[error("{0}")]
pub(crate) struct FetchError(pub(crate) String);

impl From<reqwest::Error> for FetchError {
    fn from(error: reqwest::Error) -> Self {
        // Strip the request URL so query parameters or internal hosts never enter logs.
        let error = error.without_url();
        // The first message only says that something went wrong, the cause is in the ones below.
        let mut text = error.to_string();
        let mut source = error.source();
        while let Some(cause) = source {
            text = format!("{text}: {cause}");
            source = cause.source();
        }
        Self(text)
    }
}

pub(crate) trait Fetch: Send + Sync + 'static {
    fn fetch(&self) -> impl Future<Output = Result<Vec<u8>, FetchError>> + Send;
}

/// Parses one or more PEM-encoded root CA certificates into a `RootCertStore`.
pub(crate) fn parse_ca_pem(ca_pem: &[u8]) -> Result<RootCertStore, SetupError> {
    let mut roots = RootCertStore::empty();
    let mut loaded = 0usize;
    for cert_res in CertificateDer::pem_slice_iter(ca_pem) {
        let cert = cert_res.map_err(|error| SetupError::TlsCa(error.to_string()))?;
        roots
            .add(cert)
            .map_err(|error| SetupError::TlsCa(error.to_string()))?;
        loaded += 1;
    }
    if loaded == 0 {
        return Err(SetupError::TlsCa(
            "no PEM certificates found in CA bundle".to_owned(),
        ));
    }
    Ok(roots)
}

/// Downloads the keys from one address.
pub(crate) struct HttpFetch {
    client: Client,
    address: Url,
}

impl HttpFetch {
    pub(crate) fn new(address: &str) -> Result<Self, SetupError> {
        Self::with_timeout(address, FETCH_TIMEOUT)
    }

    pub(crate) fn with_ca_pem(address: &str, ca_pem: &[u8]) -> Result<Self, SetupError> {
        let roots = parse_ca_pem(ca_pem)?;
        Self::with_timeout_and_roots(address, FETCH_TIMEOUT, roots)
    }

    pub(crate) fn with_timeout(address: &str, timeout: Duration) -> Result<Self, SetupError> {
        let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
        Self::with_timeout_and_roots(address, timeout, roots)
    }

    pub(crate) fn with_timeout_and_roots(
        address: &str,
        timeout: Duration,
        roots: RootCertStore,
    ) -> Result<Self, SetupError> {
        let address = Url::parse(address).map_err(|_| SetupError::Address)?;
        if !is_allowed(&address) {
            return Err(SetupError::Address);
        }
        let setup = |error: &dyn Error| SetupError::Client(error.to_string());
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|error| setup(&error))?
            .with_root_certificates(roots)
            .with_no_client_auth();
        let client = Client::builder()
            .tls_backend_preconfigured(tls)
            .redirect(redirect::Policy::none())
            .no_proxy()
            .connect_timeout(CONNECT_TIMEOUT.min(timeout))
            .timeout(timeout)
            .user_agent(concat!("nddev-auth-verifier/", env!("CARGO_PKG_VERSION")))
            .build()
            .map_err(|error| setup(&error))?;
        Ok(Self { client, address })
    }
}

impl Fetch for HttpFetch {
    async fn fetch(&self) -> Result<Vec<u8>, FetchError> {
        let mut response = self.client.get(self.address.as_str()).send().await?;
        if response.status() != StatusCode::OK {
            return Err(FetchError(format!("HTTP status {}", response.status())));
        }
        if response
            .content_length()
            .is_some_and(|len| len > MAX_KEY_SET_BYTES as u64)
        {
            return Err(FetchError("the answer is longer than a key set".to_owned()));
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await? {
            if body.len().saturating_add(chunk.len()) > MAX_KEY_SET_BYTES {
                return Err(FetchError("the answer is longer than a key set".to_owned()));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }
}

/// `https` anywhere, plain `http` only on this machine.
fn is_allowed(address: &Url) -> bool {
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

#[cfg(test)]
#[path = "../tests/unit/fetch.rs"]
mod tests;
