//! Checking a token with the keys at hand.

use std::fmt;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use nddev_auth_verifier_core::{
    AccessPolicy, AccessToken, KeySet, PublicKey, Reason, Refused, verify_access_token,
};
use thiserror::Error;

use crate::fetch::{Fetch, HttpFetch, SetupError};
use crate::source::{KeySource, KeysUnavailable};

/// The answer to a token that was not accepted.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum VerifyError {
    /// The token is not valid: HTTP 401 with `invalid_token`. The reason is for your log only, it
    /// helps somebody who is trying to build a token.
    #[error("invalid token")]
    Refused(Refused),
    /// The token is bound to a `DPoP` key (`cnf.jkt` is present) and must not be accepted as a
    /// plain `Authorization: Bearer` token (RFC 9449). Answer with HTTP 401 `invalid_token`.
    #[error("invalid token")]
    DpopBound,
    /// Nothing is known about the token: HTTP 503. The sender should try again later.
    #[error(transparent)]
    KeysUnavailable(#[from] KeysUnavailable),
}

type FindKey = dyn Fn(&str) -> Result<Option<PublicKey>, KeysUnavailable> + Send + Sync;

/// All that a service needs to know who is calling. Clones share the keys.
#[derive(Clone)]
pub struct TokenVerifier {
    policy: Arc<AccessPolicy>,
    keys: Keys,
    now: Arc<dyn Fn() -> i64 + Send + Sync>,
}

impl fmt::Debug for TokenVerifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TokenVerifier")
            .field("policy", &self.policy)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
enum Keys {
    Loaded(Arc<KeySource<HttpFetch>>),
    Given(Arc<FindKey>),
}

impl TokenVerifier {
    /// Loads the keys for access tokens from `address`, `/.well-known/jwks.json` of the auth
    /// server, and keeps them fresh. Never give it the address of the keys for ID tokens.
    ///
    /// The address must use `https`, except on this machine. Nothing is loaded before the first
    /// token arrives.
    pub fn new(address: &str, policy: impl Into<Arc<AccessPolicy>>) -> Result<Self, SetupError> {
        let source = KeySource::new(HttpFetch::new(address)?);
        Ok(Self::with_keys(policy, Keys::Loaded(Arc::new(source))))
    }

    /// Like [`TokenVerifier::new`], trusting only the PEM-encoded root CA certificate(s) in
    /// `ca_pem` over strict TLS 1.3 with `X25519MLKEM768`.
    pub fn with_ca_pem(
        address: &str,
        policy: impl Into<Arc<AccessPolicy>>,
        ca_pem: &[u8],
    ) -> Result<Self, SetupError> {
        let source = KeySource::new(HttpFetch::with_ca_pem(address, ca_pem)?);
        Ok(Self::with_keys(policy, Keys::Loaded(Arc::new(source))))
    }

    /// Like [`TokenVerifier::with_ca_pem`], reading the PEM root CA certificate(s) from `path`.
    pub fn with_ca_file(
        address: &str,
        policy: impl Into<Arc<AccessPolicy>>,
        path: impl AsRef<Path>,
    ) -> Result<Self, SetupError> {
        let ca_pem =
            std::fs::read(path.as_ref()).map_err(|error| SetupError::TlsCa(error.to_string()))?;
        Self::with_ca_pem(address, policy, &ca_pem)
    }

    /// Uses these keys for ever, for example in tests. The network is not used.
    pub fn with_key_set(policy: impl Into<Arc<AccessPolicy>>, keys: KeySet) -> Self {
        Self::with_key_finder(policy, move |kid| Ok(keys.get(kid)))
    }

    /// Asks `find` for the key with this id. This is for a program that has the keys itself.
    pub fn with_key_finder(
        policy: impl Into<Arc<AccessPolicy>>,
        find: impl Fn(&str) -> Result<Option<PublicKey>, KeysUnavailable> + Send + Sync + 'static,
    ) -> Self {
        Self::with_keys(policy, Keys::Given(Arc::new(find)))
    }

    fn with_keys(policy: impl Into<Arc<AccessPolicy>>, keys: Keys) -> Self {
        Self {
            policy: policy.into(),
            keys,
            now: Arc::new(system_time),
        }
    }

    /// Takes the time, in seconds since 1970, from `now` and not from the system.
    #[must_use]
    pub fn with_clock(mut self, now: impl Fn() -> i64 + Send + Sync + 'static) -> Self {
        self.now = Arc::new(now);
        self
    }

    /// Checks a token against the whole access token contract and says who is calling.
    ///
    /// Returns [`AccessToken`] including `cnf_jkt` when present so callers implementing `DPoP`
    /// (RFC 9449) can verify proof-of-possession against the key thumbprint. For plain
    /// `Authorization: Bearer` endpoints, call [`TokenVerifier::verify_bearer`] instead so
    /// `DPoP`-bound tokens are never accepted without a `DPoP` proof.
    ///
    /// It uses the keys it has and loads new ones on the side. It only waits for the network when
    /// there are no usable keys: for the first token, or after an hour without tokens. It waits
    /// for one load and not longer than 5 seconds.
    ///
    /// # Panics
    ///
    /// With loaded keys it needs a running Tokio runtime.
    pub async fn verify(&self, token: &str) -> Result<AccessToken, VerifyError> {
        let now = (self.now)();
        match &self.keys {
            Keys::Loaded(source) => verify_with(source, &self.policy, token, now).await,
            Keys::Given(find) => {
                let mut unavailable = None;
                let answer = verify_access_token(
                    token.as_bytes(),
                    &self.policy,
                    |kid| {
                        find(kid).unwrap_or_else(|error| {
                            unavailable = Some(error);
                            None
                        })
                    },
                    now,
                );
                match unavailable {
                    Some(error) => Err(error.into()),
                    None => answer.map_err(VerifyError::Refused),
                }
            }
        }
    }

    /// Checks a token presented via `Authorization: Bearer`.
    ///
    /// Runs the full contract check via [`TokenVerifier::verify`] and additionally rejects any
    /// token carrying `cnf.jkt` (`VerifyError::DpopBound`), preventing stolen `DPoP`-bound tokens
    /// from being replayed as plain Bearer credentials (RFC 9449).
    ///
    /// # Panics
    ///
    /// With loaded keys it needs a running Tokio runtime.
    pub async fn verify_bearer(&self, token: &str) -> Result<AccessToken, VerifyError> {
        let claims = self.verify(token).await?;
        if claims.cnf_jkt.is_some() {
            return Err(VerifyError::DpopBound);
        }
        Ok(claims)
    }
}

/// Without keys nothing is said about the token, not even that it is no token.
pub(crate) async fn verify_with<F: Fetch>(
    source: &Arc<KeySource<F>>,
    policy: &AccessPolicy,
    token: &str,
    now: i64,
) -> Result<AccessToken, VerifyError> {
    let keys = source.current().await?;
    verify_access_token(token.as_bytes(), policy, |kid| keys.get(kid), now).map_err(|refused| {
        if refused.reason() == Reason::KeyUnknown {
            source.key_is_unknown();
        }
        VerifyError::Refused(refused)
    })
}

fn system_time() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|since| i64::try_from(since.as_secs()).ok())
        .unwrap_or_default()
}
