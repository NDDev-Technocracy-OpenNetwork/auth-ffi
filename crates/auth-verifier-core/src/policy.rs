//! Verifier policy configuration and strict JSON parsing.

use url::Url;

use crate::error::PolicyError;
use crate::json_strict::{DEFAULT_MAX_JSON_DEPTH, StrictValue, parse_strict_json};
use crate::jwks::{Jwks, validate_bounded_id};

/// Maximum accepted policy JSON byte size.
pub const MAX_POLICY_BYTES: usize = 512 * 1024;
/// Default maximum compact JWT byte size.
pub const DEFAULT_MAX_TOKEN_BYTES: usize = 16 * 1024;
/// Hard ceiling on configurable maximum JWT byte size.
pub const HARD_MAX_TOKEN_BYTES: usize = 64 * 1024;
/// Default maximum JWKS payload byte size.
pub const DEFAULT_MAX_JWKS_BYTES: usize = 256 * 1024;
/// Hard ceiling on configurable maximum JWKS byte size.
pub const HARD_MAX_JWKS_BYTES: usize = 1024 * 1024;
/// Default maximum number of keys permitted in a JWKS document.
pub const DEFAULT_MAX_JWKS_KEYS: usize = 64;
/// Hard ceiling on number of keys in a JWKS document.
pub const HARD_MAX_JWKS_KEYS: usize = 256;
/// Default clock skew tolerance in seconds.
pub const DEFAULT_CLOCK_SKEW_SECS: u64 = 30;
/// Maximum allowed clock skew tolerance in seconds.
pub const MAX_CLOCK_SKEW_SECS: u64 = 300;
/// Default maximum allowed token lifetime (`exp - iat`) in seconds.
pub const DEFAULT_MAX_TOKEN_LIFETIME_SECS: u64 = 3600;
/// Hard ceiling on configurable maximum token lifetime in seconds (24 hours).
pub const HARD_MAX_TOKEN_LIFETIME_SECS: u64 = 86_400;
/// Default background JWKS refresh interval in seconds.
pub const DEFAULT_JWKS_REFRESH_INTERVAL_SECS: u64 = 300;
/// Default hard expiry cutoff for cached remote JWKS in seconds.
pub const DEFAULT_JWKS_HARD_TTL_SECS: u64 = 3600;
/// Default HTTP connect timeout in milliseconds.
pub const DEFAULT_HTTP_CONNECT_TIMEOUT_MS: u64 = 3_000;
/// Default HTTP read timeout in milliseconds.
pub const DEFAULT_HTTP_READ_TIMEOUT_MS: u64 = 5_000;
/// Default per-issuer cooldown between unknown-kid triggered refreshes in seconds.
pub const DEFAULT_UNKNOWN_KID_COOLDOWN_SECS: u64 = 10;
/// Maximum PEM bundle size for optional custom root CA certificates.
pub const MAX_TLS_CA_PEM_BYTES: usize = 64 * 1024;

const MAX_ISSUER_OR_AUD_LEN: usize = 512;
const MAX_URI_LEN: usize = 2048;

/// Explicit verification and JWKS fetch policy.
///
/// Key retrieval endpoints are configured exclusively via this trusted policy;
/// key URLs or embedded keys in JWT headers are unconditionally rejected.
#[derive(Debug, Clone)]
pub struct Policy {
    /// Exact expected `iss` claim.
    pub issuer: String,
    /// Exact intended API `aud` claim.
    pub audience: String,
    /// Whether multi-element `aud` arrays are permitted (default: `false`).
    pub allow_multiple_audiences: bool,
    /// Optional exact required `tenant` claim.
    pub required_tenant: Option<String>,
    /// Optional exact required `purpose` claim.
    pub required_purpose: Option<String>,
    /// Optional trusted offline/initial JWKS snapshot.
    pub static_jwks: Option<Jwks>,
    /// Optional trusted `https://` JWKS endpoint URI.
    pub jwks_uri: Option<String>,
    /// Optional custom root CA PEM bundle for HTTPS JWKS verification.
    pub tls_ca_pem: Option<String>,
    /// Allowed clock skew in seconds (bounded `<= 300`).
    pub clock_skew_secs: u64,
    /// Maximum allowed token lifetime (`exp - iat`) in seconds.
    pub max_token_lifetime_secs: u64,
    /// Maximum accepted JWT byte length.
    pub max_token_bytes: usize,
    /// Maximum accepted JWKS byte length.
    pub max_jwks_bytes: usize,
    /// Maximum accepted key count in a JWKS document.
    pub max_jwks_keys: usize,
    /// Nominal interval between background JWKS refreshes in seconds.
    pub jwks_refresh_interval_secs: u64,
    /// Hard cutoff age after which cached remote JWKS is rejected as unavailable.
    pub jwks_hard_ttl_secs: u64,
    /// Connect timeout for HTTPS JWKS fetches in milliseconds.
    pub http_connect_timeout_ms: u64,
    /// Request/read timeout for HTTPS JWKS fetches in milliseconds.
    pub http_read_timeout_ms: u64,
    /// Minimum cooldown between unknown-kid triggered refreshes in seconds.
    pub unknown_kid_refresh_cooldown_secs: u64,
}

impl Policy {
    /// Parses and strictly validates a verifier policy from UTF-8 JSON bytes.
    ///
    /// Rejects duplicate keys, unknown policy fields, non-HTTPS URIs, invalid
    /// bounds, and policies without either `static_jwks` or `jwks_uri`.
    #[allow(clippy::too_many_lines)]
    pub fn from_json_bytes(bytes: &[u8]) -> Result<Self, PolicyError> {
        let root = parse_strict_json(bytes, MAX_POLICY_BYTES, DEFAULT_MAX_JSON_DEPTH)?;
        let obj = root
            .as_object()
            .ok_or(PolicyError::InvalidConfig("policy root must be a JSON object"))?;

        for key in obj.keys() {
            if !is_known_policy_key(key) {
                return Err(PolicyError::InvalidField(format!(
                    "unknown policy field: {key}"
                )));
            }
        }

        let issuer = req_bounded_str(obj, "issuer", MAX_ISSUER_OR_AUD_LEN)?;
        let audience = req_bounded_str(obj, "audience", MAX_ISSUER_OR_AUD_LEN)?;
        let allow_multiple_audiences = opt_bool(obj, "allow_multiple_audiences")?.unwrap_or(false);
        let required_tenant = opt_bounded_str(obj, "required_tenant", 128)?;
        let required_purpose = opt_bounded_str(obj, "required_purpose", 64)?;

        let clock_skew_secs = opt_u64(obj, "clock_skew_secs")?.unwrap_or(DEFAULT_CLOCK_SKEW_SECS);
        if clock_skew_secs > MAX_CLOCK_SKEW_SECS {
            return Err(PolicyError::InvalidConfig("clock_skew_secs exceeds maximum (300)"));
        }

        let max_token_lifetime_secs =
            opt_u64(obj, "max_token_lifetime_secs")?.unwrap_or(DEFAULT_MAX_TOKEN_LIFETIME_SECS);
        if max_token_lifetime_secs == 0 || max_token_lifetime_secs > HARD_MAX_TOKEN_LIFETIME_SECS {
            return Err(PolicyError::InvalidConfig(
                "max_token_lifetime_secs must be in 1..=86400",
            ));
        }

        let max_token_bytes =
            opt_usize(obj, "max_token_bytes")?.unwrap_or(DEFAULT_MAX_TOKEN_BYTES);
        if !(256..=HARD_MAX_TOKEN_BYTES).contains(&max_token_bytes) {
            return Err(PolicyError::InvalidConfig(
                "max_token_bytes must be in 256..=65536",
            ));
        }

        let max_jwks_bytes = opt_usize(obj, "max_jwks_bytes")?.unwrap_or(DEFAULT_MAX_JWKS_BYTES);
        if !(256..=HARD_MAX_JWKS_BYTES).contains(&max_jwks_bytes) {
            return Err(PolicyError::InvalidConfig(
                "max_jwks_bytes must be in 256..=1048576",
            ));
        }

        let max_jwks_keys = opt_usize(obj, "max_jwks_keys")?.unwrap_or(DEFAULT_MAX_JWKS_KEYS);
        if !(1..=HARD_MAX_JWKS_KEYS).contains(&max_jwks_keys) {
            return Err(PolicyError::InvalidConfig(
                "max_jwks_keys must be in 1..=256",
            ));
        }

        let jwks_refresh_interval_secs = opt_u64(obj, "jwks_refresh_interval_secs")?
            .unwrap_or(DEFAULT_JWKS_REFRESH_INTERVAL_SECS);
        if !(1..=86_400).contains(&jwks_refresh_interval_secs) {
            return Err(PolicyError::InvalidConfig(
                "jwks_refresh_interval_secs must be in 1..=86400",
            ));
        }

        let jwks_hard_ttl_secs =
            opt_u64(obj, "jwks_hard_ttl_secs")?.unwrap_or(DEFAULT_JWKS_HARD_TTL_SECS);
        if jwks_hard_ttl_secs < jwks_refresh_interval_secs || jwks_hard_ttl_secs > 604_800 {
            return Err(PolicyError::InvalidConfig(
                "jwks_hard_ttl_secs must be >= jwks_refresh_interval_secs and <= 604800",
            ));
        }

        let http_connect_timeout_ms =
            opt_u64(obj, "http_connect_timeout_ms")?.unwrap_or(DEFAULT_HTTP_CONNECT_TIMEOUT_MS);
        if !(100..=30_000).contains(&http_connect_timeout_ms) {
            return Err(PolicyError::InvalidConfig(
                "http_connect_timeout_ms must be in 100..=30000",
            ));
        }

        let http_read_timeout_ms =
            opt_u64(obj, "http_read_timeout_ms")?.unwrap_or(DEFAULT_HTTP_READ_TIMEOUT_MS);
        if !(100..=30_000).contains(&http_read_timeout_ms) {
            return Err(PolicyError::InvalidConfig(
                "http_read_timeout_ms must be in 100..=30000",
            ));
        }

        let unknown_kid_refresh_cooldown_secs = opt_u64(obj, "unknown_kid_refresh_cooldown_secs")?
            .unwrap_or(DEFAULT_UNKNOWN_KID_COOLDOWN_SECS);
        if !(1..=3_600).contains(&unknown_kid_refresh_cooldown_secs) {
            return Err(PolicyError::InvalidConfig(
                "unknown_kid_refresh_cooldown_secs must be in 1..=3600",
            ));
        }

        let jwks_uri = match obj.get("jwks_uri") {
            None | Some(StrictValue::Null) => None,
            Some(v) => {
                let uri = v
                    .as_str()
                    .ok_or_else(|| PolicyError::InvalidField("jwks_uri must be a string".into()))?;
                validate_https_uri(uri)?;
                Some(uri.to_owned())
            }
        };

        let tls_ca_pem = match obj.get("tls_ca_pem") {
            None | Some(StrictValue::Null) => None,
            Some(v) => {
                let pem = v.as_str().ok_or_else(|| {
                    PolicyError::InvalidField("tls_ca_pem must be a string".into())
                })?;
                if pem.is_empty() || pem.len() > MAX_TLS_CA_PEM_BYTES {
                    return Err(PolicyError::InvalidConfig(
                        "tls_ca_pem must be non-empty and <= 65536 bytes",
                    ));
                }
                if !pem.contains("-----BEGIN CERTIFICATE-----") {
                    return Err(PolicyError::InvalidConfig(
                        "tls_ca_pem must contain PEM certificate data",
                    ));
                }
                Some(pem.to_owned())
            }
        };

        let static_jwks = match obj.get("static_jwks") {
            None | Some(StrictValue::Null) => None,
            Some(StrictValue::String(raw_json)) => {
                Some(Jwks::from_json_bytes(
                    raw_json.as_bytes(),
                    max_jwks_bytes,
                    max_jwks_keys,
                )?)
            }
            Some(obj_val @ StrictValue::Object(_)) => {
                Some(Jwks::from_strict_value(obj_val, max_jwks_keys)?)
            }
            Some(_) => {
                return Err(PolicyError::InvalidField(
                    "static_jwks must be a JSON object or JSON string".into(),
                ));
            }
        };

        if static_jwks.is_none() && jwks_uri.is_none() {
            return Err(PolicyError::InvalidConfig(
                "policy must specify static_jwks, jwks_uri, or both",
            ));
        }

        Ok(Self {
            issuer,
            audience,
            allow_multiple_audiences,
            required_tenant,
            required_purpose,
            static_jwks,
            jwks_uri,
            tls_ca_pem,
            clock_skew_secs,
            max_token_lifetime_secs,
            max_token_bytes,
            max_jwks_bytes,
            max_jwks_keys,
            jwks_refresh_interval_secs,
            jwks_hard_ttl_secs,
            http_connect_timeout_ms,
            http_read_timeout_ms,
            unknown_kid_refresh_cooldown_secs,
        })
    }
}

fn is_known_policy_key(key: &str) -> bool {
    matches!(
        key,
        "issuer"
            | "audience"
            | "allow_multiple_audiences"
            | "required_tenant"
            | "required_purpose"
            | "static_jwks"
            | "jwks_uri"
            | "tls_ca_pem"
            | "clock_skew_secs"
            | "max_token_lifetime_secs"
            | "max_token_bytes"
            | "max_jwks_bytes"
            | "max_jwks_keys"
            | "jwks_refresh_interval_secs"
            | "jwks_hard_ttl_secs"
            | "http_connect_timeout_ms"
            | "http_read_timeout_ms"
            | "unknown_kid_refresh_cooldown_secs"
    )
}

fn validate_https_uri(uri: &str) -> Result<(), PolicyError> {
    if uri.is_empty() || uri.len() > MAX_URI_LEN {
        return Err(PolicyError::InvalidConfig(
            "jwks_uri is empty or exceeds maximum length",
        ));
    }
    let parsed = Url::parse(uri)
        .map_err(|_| PolicyError::InvalidConfig("jwks_uri is not a valid URL"))?;
    if parsed.scheme() != "https" {
        return Err(PolicyError::InvalidConfig("jwks_uri must use the https scheme"));
    }
    if parsed.host_str().is_none() {
        return Err(PolicyError::InvalidConfig("jwks_uri must include a host"));
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err(PolicyError::InvalidConfig(
            "jwks_uri must not contain userinfo credentials",
        ));
    }
    if parsed.fragment().is_some() {
        return Err(PolicyError::InvalidConfig(
            "jwks_uri must not contain a fragment",
        ));
    }
    Ok(())
}

fn req_bounded_str(
    obj: &std::collections::BTreeMap<String, StrictValue>,
    name: &str,
    max_len: usize,
) -> Result<String, PolicyError> {
    let val = obj
        .get(name)
        .and_then(StrictValue::as_str)
        .ok_or_else(|| PolicyError::InvalidField(format!("{name} is required and must be a string")))?;
    if !validate_bounded_id(val, max_len) {
        return Err(PolicyError::InvalidField(format!(
            "{name} is empty, too long, or contains control characters"
        )));
    }
    Ok(val.to_owned())
}

fn opt_bounded_str(
    obj: &std::collections::BTreeMap<String, StrictValue>,
    name: &str,
    max_len: usize,
) -> Result<Option<String>, PolicyError> {
    match obj.get(name) {
        None | Some(StrictValue::Null) => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or_else(|| PolicyError::InvalidField(format!("{name} must be a string")))?;
            if !validate_bounded_id(s, max_len) {
                return Err(PolicyError::InvalidField(format!(
                    "{name} is empty, too long, or contains control characters"
                )));
            }
            Ok(Some(s.to_owned()))
        }
    }
}

fn opt_bool(
    obj: &std::collections::BTreeMap<String, StrictValue>,
    name: &str,
) -> Result<Option<bool>, PolicyError> {
    match obj.get(name) {
        None | Some(StrictValue::Null) => Ok(None),
        Some(v) => v
            .as_bool()
            .map(Some)
            .ok_or_else(|| PolicyError::InvalidField(format!("{name} must be a boolean"))),
    }
}

fn opt_u64(
    obj: &std::collections::BTreeMap<String, StrictValue>,
    name: &str,
) -> Result<Option<u64>, PolicyError> {
    match obj.get(name) {
        None | Some(StrictValue::Null) => Ok(None),
        Some(v) => v.as_u64_exact().map(Some).ok_or_else(|| {
            PolicyError::InvalidField(format!("{name} must be a non-negative integer"))
        }),
    }
}

fn opt_usize(
    obj: &std::collections::BTreeMap<String, StrictValue>,
    name: &str,
) -> Result<Option<usize>, PolicyError> {
    match opt_u64(obj, name)? {
        None => Ok(None),
        Some(v) => usize::try_from(v)
            .map(Some)
            .map_err(|_| PolicyError::InvalidField(format!("{name} exceeds platform usize"))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_http_jwks_uri() {
        let json = br#"{"issuer":"https://auth.example","audience":"api","jwks_uri":"http://auth.example/jwks.json"}"#;
        let err = Policy::from_json_bytes(json).unwrap_err();
        assert!(matches!(err, PolicyError::InvalidConfig(_)));
    }

    #[test]
    fn rejects_unknown_policy_field() {
        let json = br#"{"issuer":"https://auth.example","audience":"api","jwks_uri":"https://auth.example/jwks.json","typo":true}"#;
        let err = Policy::from_json_bytes(json).unwrap_err();
        assert!(matches!(err, PolicyError::InvalidField(_)));
    }

    #[test]
    fn rejects_policy_without_key_source() {
        let json = br#"{"issuer":"https://auth.example","audience":"api"}"#;
        let err = Policy::from_json_bytes(json).unwrap_err();
        assert!(matches!(err, PolicyError::InvalidConfig(_)));
    }
}
