//! Who is calling, as an argument of an axum handler.

use std::sync::Arc;

use axum::Json;
use axum::extract::{FromRef, FromRequestParts};
use axum::http::header::AUTHORIZATION;
use axum::http::request::Parts;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use oxi_auth_verify_core::AccessToken;
use thiserror::Error;

use crate::verifier::{TokenVerifier, VerifyError};

/// Who is calling, taken from an `Authorization: Bearer` access token alone.
///
/// Works when the router state is [`TokenVerifier`], a state type implementing
/// `FromRef<S> for TokenVerifier`, or an `Arc<S>` of such a type.
///
/// Rejects `DPoP`-bound tokens (`cnf.jkt` present) so a stolen `DPoP` token cannot be replayed on a
/// plain Bearer endpoint.
///
/// It does not notice that the session was revoked or the account was blocked after the token was
/// issued, and it does not say what the caller may do. Where that matters ask the auth server.
#[derive(Debug, Clone)]
pub struct LocalJwksPrincipal {
    pub claims: AccessToken,
}

/// Why a request was not let in. As a response it does not tell the sender what is wrong with the
/// token.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum TokenRejection {
    #[error("missing Authorization header")]
    MissingCredentials,
    #[error("expected a Bearer token")]
    NotBearer,
    #[error(transparent)]
    Token(#[from] VerifyError),
}

impl TokenRejection {
    pub fn status(&self) -> StatusCode {
        match self {
            Self::MissingCredentials
            | Self::NotBearer
            | Self::Token(VerifyError::Refused(_) | VerifyError::DpopBound) => {
                StatusCode::UNAUTHORIZED
            }
            Self::Token(VerifyError::KeysUnavailable(_)) => StatusCode::SERVICE_UNAVAILABLE,
        }
    }

    pub fn code(&self) -> &'static str {
        match self {
            Self::MissingCredentials => "missing_credentials",
            Self::NotBearer | Self::Token(VerifyError::Refused(_) | VerifyError::DpopBound) => {
                "invalid_token"
            }
            Self::Token(VerifyError::KeysUnavailable(_)) => "keys_unavailable",
        }
    }
}

impl IntoResponse for TokenRejection {
    fn into_response(self) -> Response {
        let body = serde_json::json!({ "error": self.code(), "message": self.to_string() });
        (self.status(), Json(body)).into_response()
    }
}

/// A state in an `Arc` gives its verifier like the state itself.
impl<T> FromRef<Arc<T>> for TokenVerifier
where
    Self: FromRef<T>,
{
    fn from_ref(state: &Arc<T>) -> Self {
        Self::from_ref(state.as_ref())
    }
}

impl<S> FromRequestParts<S> for LocalJwksPrincipal
where
    TokenVerifier: FromRef<S>,
    S: Send + Sync,
{
    type Rejection = TokenRejection;

    async fn from_request_parts(parts: &mut Parts, state: &S) -> Result<Self, Self::Rejection> {
        let token = bearer_token(&parts.headers)?.ok_or(TokenRejection::MissingCredentials)?;
        match TokenVerifier::from_ref(state).verify_bearer(token).await {
            Ok(claims) => Ok(Self { claims }),
            Err(error) => {
                match error {
                    VerifyError::Refused(refused) => {
                        // Only at the debug level: anyone can send bad tokens.
                        tracing::debug!(
                            name: "token_refused",
                            target: "oxi_auth_verify.request",
                            status_class = "4xx",
                            error_category = "auth",
                            "token refused: {}",
                            refused.reason()
                        );
                    }
                    VerifyError::DpopBound => {
                        tracing::debug!(
                            name: "token_refused",
                            target: "oxi_auth_verify.request",
                            status_class = "4xx",
                            error_category = "auth",
                            "token refused: dpop_bound_as_bearer"
                        );
                    }
                    VerifyError::KeysUnavailable(_) => {}
                }
                Err(error.into())
            }
        }
    }
}

/// The token of `Authorization: Bearer`, or `None` without the header.
///
/// Refuses duplicate `Authorization` headers and empty `Bearer ` values so an ambiguous request
/// never passes and never wakes the key loader.
pub fn bearer_token(headers: &HeaderMap) -> Result<Option<&str>, TokenRejection> {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return Ok(None);
    };
    if values.next().is_some() {
        return Err(TokenRejection::NotBearer);
    }
    let token = value
        .to_str()
        .ok()
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|v| !v.is_empty());
    token.map(Some).ok_or(TokenRejection::NotBearer)
}
