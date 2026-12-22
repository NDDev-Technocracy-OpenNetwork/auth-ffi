//! The JSON policy of the C ABI: what a token must say, and where the keys come from.

use nddev_auth_verifier_core::{AccessPolicy, KeySet, PrincipalKind};
use serde::{Deserialize, Deserializer};
use serde_json::value::RawValue;
use url::Url;

/// Maximum accepted policy JSON byte size.
pub(crate) const MAX_POLICY_BYTES: usize = 512 * 1024;
const MAX_TLS_CA_PEM_BYTES: usize = 64 * 1024;
const MAX_URI_BYTES: usize = 2048;

/// The settings as they are written. Unknown and repeated names are errors.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Settings<'a> {
    issuer: String,
    audience: String,
    allowed_principal_kinds: Vec<String>,
    #[serde(default, deserialize_with = "not_null")]
    required_tenant_id: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    required_place_id: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    clock_skew_secs: Option<i64>,
    #[serde(default, deserialize_with = "not_null")]
    max_token_lifetime_secs: Option<i64>,
    #[serde(borrow, default, deserialize_with = "not_null")]
    static_jwks: Option<&'a RawValue>,
    #[serde(default, deserialize_with = "not_null")]
    jwks_uri: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    tls_ca_pem: Option<String>,
    #[serde(default, deserialize_with = "not_null")]
    max_jwks_bytes: Option<u64>,
    #[serde(default, deserialize_with = "not_null")]
    max_jwks_keys: Option<u64>,
    #[serde(default, deserialize_with = "not_null")]
    jwks_refresh_interval_secs: Option<u64>,
    #[serde(default, deserialize_with = "not_null")]
    jwks_hard_ttl_secs: Option<u64>,
    #[serde(default, deserialize_with = "not_null")]
    http_connect_timeout_ms: Option<u64>,
    #[serde(default, deserialize_with = "not_null")]
    http_read_timeout_ms: Option<u64>,
    #[serde(default, deserialize_with = "not_null")]
    unknown_kid_refresh_cooldown_secs: Option<u64>,
}

/// A setting may be left out, but `null` is an error. Otherwise an empty variable in somebody's
/// configuration would silently switch a check off.
fn not_null<'de, D: Deserializer<'de>, T: Deserialize<'de>>(
    input: D,
) -> Result<Option<T>, D::Error> {
    T::deserialize(input).map(Some)
}

/// A checked policy.
#[derive(Debug, Clone)]
pub(crate) struct Policy {
    pub(crate) access: AccessPolicy,
    pub(crate) static_jwks: Option<KeySet>,
    pub(crate) jwks_uri: Option<String>,
    pub(crate) tls_ca_pem: Option<String>,
    pub(crate) max_jwks_bytes: usize,
    pub(crate) max_jwks_keys: usize,
    pub(crate) jwks_refresh_interval_secs: u64,
    pub(crate) jwks_hard_ttl_secs: u64,
    pub(crate) http_connect_timeout_ms: u64,
    pub(crate) http_read_timeout_ms: u64,
    pub(crate) unknown_kid_refresh_cooldown_secs: u64,
}

impl Policy {
    /// Returns `None` for any policy that is not completely understood.
    pub(crate) fn from_json(bytes: &[u8]) -> Option<Self> {
        let settings: Settings = serde_json::from_slice(bytes).ok()?;

        let kinds: Option<Vec<PrincipalKind>> = settings
            .allowed_principal_kinds
            .iter()
            .map(|name| PrincipalKind::from_name(name))
            .collect();
        let mut access = AccessPolicy::new(&settings.issuer, &settings.audience, &kinds?).ok()?;
        if let Some(id) = &settings.required_tenant_id {
            access = access.require_tenant(id).ok()?;
        }
        if let Some(id) = &settings.required_place_id {
            access = access.require_place(id).ok()?;
        }
        if let Some(seconds) = settings.clock_skew_secs {
            access = access.clock_skew_secs(seconds).ok()?;
        }
        if let Some(seconds) = settings.max_token_lifetime_secs {
            access = access.max_lifetime_secs(seconds).ok()?;
        }

        if let Some(uri) = &settings.jwks_uri {
            check_https(uri)?;
        }
        if let Some(pem) = &settings.tls_ca_pem {
            let is_pem = pem.contains("-----BEGIN CERTIFICATE-----");
            (is_pem && pem.len() <= MAX_TLS_CA_PEM_BYTES).then_some(())?;
        }
        let within = |value: Option<u64>, default: u64, least: u64, most: u64| {
            let value = value.unwrap_or(default);
            (least..=most).contains(&value).then_some(value)
        };
        let refresh = within(settings.jwks_refresh_interval_secs, 300, 1, 86_400)?;
        let policy = Self {
            access,
            static_jwks: None,
            tls_ca_pem: settings.tls_ca_pem,
            max_jwks_bytes: usize::try_from(within(
                settings.max_jwks_bytes,
                262_144,
                256,
                262_144,
            )?)
            .ok()?,
            max_jwks_keys: usize::try_from(within(settings.max_jwks_keys, 64, 1, 64)?).ok()?,
            jwks_refresh_interval_secs: refresh,
            jwks_hard_ttl_secs: within(
                settings.jwks_hard_ttl_secs,
                3600.max(refresh),
                refresh,
                604_800,
            )?,
            http_connect_timeout_ms: within(settings.http_connect_timeout_ms, 3_000, 100, 30_000)?,
            http_read_timeout_ms: within(settings.http_read_timeout_ms, 5_000, 100, 30_000)?,
            unknown_kid_refresh_cooldown_secs: within(
                settings.unknown_kid_refresh_cooldown_secs,
                30,
                30,
                3_600,
            )?,
            jwks_uri: settings.jwks_uri,
        };
        let static_jwks = match settings.static_jwks {
            None => None,
            Some(raw) => Some(policy.read_static_jwks(raw)?),
        };
        (static_jwks.is_some() || policy.jwks_uri.is_some()).then_some(())?;
        Some(Self {
            static_jwks,
            ..policy
        })
    }

    /// Reads a key set within the limits of this policy.
    pub(crate) fn read_jwks(&self, bytes: &[u8]) -> Option<KeySet> {
        let keys = KeySet::from_json(bytes).ok()?;
        (bytes.len() <= self.max_jwks_bytes && keys.kids().count() <= self.max_jwks_keys)
            .then_some(keys)
    }

    /// The set is a JSON object, or the text of one in a string.
    fn read_static_jwks(&self, raw: &RawValue) -> Option<KeySet> {
        match serde_json::from_str::<String>(raw.get()) {
            Ok(text) => self.read_jwks(text.as_bytes()),
            Err(_) => self.read_jwks(raw.get().as_bytes()),
        }
    }
}

fn check_https(uri: &str) -> Option<()> {
    let parsed = Url::parse(uri).ok()?;
    let good = uri.len() <= MAX_URI_BYTES
        && parsed.scheme() == "https"
        && parsed.host_str().is_some()
        && parsed.username().is_empty()
        && parsed.password().is_none()
        && parsed.fragment().is_none();
    good.then_some(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn opens(settings: &str) -> bool {
        let policy = format!(
            r#"{{"issuer":"https://issuer.example.test","audience":"api","allowed_principal_kinds":["service"]{settings}}}"#
        );
        Policy::from_json(policy.as_bytes()).is_some()
    }

    #[test]
    fn a_key_address_must_be_plain_https() {
        assert!(opens(
            r#","jwks_uri":"https://issuer.example.test/jwks.json""#
        ));
        for uri in [
            "http://issuer.example.test/jwks.json",
            "https://user:secret@issuer.example.test/jwks.json",
            "https://issuer.example.test/jwks.json#part",
            "jwks.json",
            "",
        ] {
            assert!(!opens(&format!(r#","jwks_uri":"{uri}""#)), "{uri}");
        }
    }

    #[test]
    fn network_settings_have_limits() {
        let with = |setting: &str| {
            opens(&format!(
                r#","jwks_uri":"https://issuer.example.test/jwks.json",{setting}"#
            ))
        };
        assert!(
            with(r#""jwks_refresh_interval_secs":7200"#),
            "the default cutoff follows"
        );
        assert!(with(
            r#""jwks_refresh_interval_secs":10,"jwks_hard_ttl_secs":10"#
        ));
        for setting in [
            r#""jwks_refresh_interval_secs":10,"jwks_hard_ttl_secs":9"#,
            r#""jwks_refresh_interval_secs":0"#,
            r#""http_connect_timeout_ms":99"#,
            r#""http_read_timeout_ms":30001"#,
            r#""unknown_kid_refresh_cooldown_secs":29"#,
            r#""tls_ca_pem":"not a certificate""#,
            r#""tls_ca_pem":null"#,
            r#""max_jwks_bytes":262145"#,
        ] {
            assert!(!with(setting), "{setting}");
        }
    }
}
