//! Access tokens: fields, time and policy. Rules C1 to C15, D1 to D6 and P1 to P3.

use std::fmt;

use serde::{Serialize, Serializer};

use crate::json::{Json, Object};
use crate::keys::PublicKey;
use crate::reason::{Reason, Refused};
use crate::refuse::{refuse, require};
use crate::signed::{decode, verify_signed};

/// The `typ` of an access token.
pub const ACCESS_TOKEN_TYP: &str = "at+jwt";
const MAX_SCOPES: usize = 64;
const MAX_LIFETIME_SECS: i64 = 3600;
const MAX_CLOCK_SKEW_SECS: i64 = 300;
const SERVICE: &str = "service:";

/// Who is calling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PrincipalKind {
    /// A person with an account.
    Interactive,
    /// A program.
    Service,
}

impl PrincipalKind {
    /// Every kind.
    pub const ALL: [Self; 2] = [Self::Interactive, Self::Service];

    /// The value of `principal_kind`.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Interactive => "interactive",
            Self::Service => "service",
        }
    }

    /// The kind with this name, if there is one.
    pub fn from_name(name: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|kind| kind.as_str() == name)
    }

    /// Rule C6.
    fn fits(self, sub: &str, client_id: &str) -> bool {
        match self {
            Self::Service => sub.strip_prefix(SERVICE) == Some(client_id),
            Self::Interactive => !sub.starts_with(SERVICE),
        }
    }
}

impl Serialize for PrincipalKind {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// A setting that an [`AccessPolicy`] cannot have.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct InvalidPolicy(&'static str);

impl fmt::Display for InvalidPolicy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.0)
    }
}

impl std::error::Error for InvalidPolicy {}

/// What an access token must say to be accepted.
#[derive(Debug, Clone)]
pub struct AccessPolicy {
    issuer: String,
    audience: String,
    kinds: Vec<PrincipalKind>,
    tenant_id: Option<String>,
    place_id: Option<String>,
    clock_skew_secs: i64,
    max_lifetime_secs: i64,
}

impl AccessPolicy {
    /// A policy for one issuer and one audience. There is no default for `kinds`: list the
    /// kinds of principals that your application really serves.
    pub fn new(
        issuer: &str,
        audience: &str,
        kinds: &[PrincipalKind],
    ) -> Result<Self, InvalidPolicy> {
        check(
            is_identifier(issuer),
            "the issuer is empty or has a control character or an outer space",
        )?;
        check(
            is_identifier(audience),
            "the audience is empty or has a control character or an outer space",
        )?;
        check(!kinds.is_empty(), "no principal kind is allowed")?;
        Ok(Self {
            issuer: issuer.to_owned(),
            audience: audience.to_owned(),
            kinds: kinds.to_vec(),
            tenant_id: None,
            place_id: None,
            clock_skew_secs: 30,
            max_lifetime_secs: MAX_LIFETIME_SECS,
        })
    }

    /// Accept only this organization.
    pub fn require_tenant(mut self, tenant_id: &str) -> Result<Self, InvalidPolicy> {
        check(
            is_uuid(tenant_id),
            "the required organization is not a lowercase UUID",
        )?;
        self.tenant_id = Some(tenant_id.to_owned());
        Ok(self)
    }

    /// Accept only this place. A service token without a place is refused then.
    pub fn require_place(mut self, place_id: &str) -> Result<Self, InvalidPolicy> {
        check(
            is_uuid(place_id),
            "the required place is not a lowercase UUID",
        )?;
        self.place_id = Some(place_id.to_owned());
        Ok(self)
    }

    /// How far the clocks of the issuer and the verifier may differ, 0 to 300. Default: 30.
    pub fn clock_skew_secs(mut self, seconds: i64) -> Result<Self, InvalidPolicy> {
        check(
            (0..=MAX_CLOCK_SKEW_SECS).contains(&seconds),
            "the clock tolerance is not in 0..=300 seconds",
        )?;
        self.clock_skew_secs = seconds;
        Ok(self)
    }

    /// The longest accepted lifetime, 1 to 3600. Default: 3600.
    pub fn max_lifetime_secs(mut self, seconds: i64) -> Result<Self, InvalidPolicy> {
        check(
            (1..=MAX_LIFETIME_SECS).contains(&seconds),
            "the maximum lifetime is not in 1..=3600 seconds",
        )?;
        self.max_lifetime_secs = seconds;
        Ok(self)
    }
}

fn check(condition: bool, message: &'static str) -> Result<(), InvalidPolicy> {
    condition.then_some(()).ok_or(InvalidPolicy(message))
}

/// The checked fields of an accepted access token.
///
/// They say who is calling. They do not say what the caller may do, and the token may have
/// been revoked a moment ago: both are for your application to check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
#[allow(missing_docs)] // The names and meanings are those of the contract.
pub struct AccessToken {
    pub kid: String,
    pub iss: String,
    pub aud: String,
    pub sub: String,
    pub client_id: String,
    pub jti: String,
    pub token_use: &'static str,
    pub principal_kind: PrincipalKind,
    pub tenant_id: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub place_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub membership_ver: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_time: Option<i64>,
    pub iat: i64,
    pub nbf: i64,
    pub exp: i64,
    pub scopes: Vec<String>,
    pub amr: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cnf_jkt: Option<String>,
}

/// Checks an access token against the whole contract.
///
/// `key` finds a public key by its id, so the keys can live anywhere and change at any time.
/// For a downloaded set pass `|kid| set.get(kid)`. `now` is the current Unix time in seconds.
///
/// # Example
///
/// ```no_run
/// use nddev_auth_verifier_core::{AccessPolicy, KeySet, PrincipalKind, verify_access_token};
///
/// # fn main() -> Result<(), Box<dyn std::error::Error>> {
/// # let (jwks, token, now) = (b"", b"", 0);
/// let keys = KeySet::from_json(jwks)?;
/// let policy = AccessPolicy::new(
///     "https://issuer.example",
///     "https://api.example",
///     &[PrincipalKind::Interactive],
/// )?;
/// match verify_access_token(token, &policy, |kid| keys.get(kid), now) {
///     Ok(caller) => println!("{} of {}", caller.sub, caller.tenant_id),
///     Err(refused) => eprintln!("{refused}"), // For the log. The sender only learns "401".
/// }
/// # Ok(())
/// # }
/// ```
pub fn verify_access_token(
    token: &[u8],
    policy: &AccessPolicy,
    key: impl FnOnce(&str) -> Option<PublicKey>,
    now: i64,
) -> Result<AccessToken, Refused> {
    let signed = verify_signed(token, ACCESS_TOKEN_TYP, key)?;
    let caller = read_fields(signed.kid(), &signed.fields, policy)?;
    check_time(&caller, policy, now)?;

    let allowed = policy.kinds.contains(&caller.principal_kind);
    require(allowed, "P1", Reason::PrincipalKindNotAllowed)?;
    let tenant = policy
        .tenant_id
        .as_ref()
        .is_none_or(|id| *id == caller.tenant_id);
    require(tenant, "P2", Reason::TenantIdMismatch)?;
    let place = policy.place_id.is_none() || policy.place_id == caller.place_id;
    require(place, "P3", Reason::PlaceIdMismatch)?;
    Ok(caller)
}

#[allow(clippy::too_many_lines)] // One line per rule, in the order of the contract.
fn read_fields(
    key_id: &str,
    fields: &Object,
    policy: &AccessPolicy,
) -> Result<AccessToken, Refused> {
    let iss = field(fields, "iss", "C1", text, Reason::IssInvalid)?;
    let iss = present(iss, "C1", Reason::IssMissing)?;
    require(iss == policy.issuer, "C1", Reason::IssMismatch)?;

    let aud = field(fields, "aud", "C2", text, Reason::AudInvalid)?;
    let aud = present(aud, "C2", Reason::AudMissing)?;
    require(aud == policy.audience, "C2", Reason::AudMismatch)?;

    let token_use = field(fields, "token_use", "C3", text, Reason::TokenUseInvalid)?;
    let token_use = present(token_use, "C3", Reason::TokenUseMissing)?;
    require(token_use == "access", "C3", Reason::TokenUseMismatch)?;

    let kind = field(
        fields,
        "principal_kind",
        "C4",
        text,
        Reason::PrincipalKindInvalid,
    )?;
    let kind = present(kind, "C4", Reason::PrincipalKindMissing)?;
    let kind = match PrincipalKind::from_name(&kind) {
        Some(kind) => kind,
        None => refuse("C4", Reason::PrincipalKindUnknown, || {
            PrincipalKind::Interactive
        })?,
    };
    let is_person = kind == PrincipalKind::Interactive;
    let is_service = kind == PrincipalKind::Service;

    let client_id = field(
        fields,
        "client_id",
        "C5",
        identifier,
        Reason::ClientIdInvalid,
    )?;
    let client_id = present(client_id, "C5", Reason::ClientIdMissing)?;
    let jti = field(fields, "jti", "C5", identifier, Reason::JtiInvalid)?;
    let jti = present(jti, "C5", Reason::JtiMissing)?;
    let sub = field(fields, "sub", "C5", identifier, Reason::SubInvalid)?;
    let sub = present(sub, "C5", Reason::SubMissing)?;
    require(kind.fits(&sub, &client_id), "C6", Reason::SubKindMismatch)?;

    let tenant_id = field(fields, "tenant_id", "C7", uuid, Reason::TenantIdInvalid)?;
    let tenant_id = present(tenant_id, "C7", Reason::TenantIdMissing)?;
    let place_id = field(fields, "place_id", "C8", uuid, Reason::PlaceIdInvalid)?;
    require(
        place_id.is_some() || is_service,
        "C8",
        Reason::PlaceIdMissing,
    )?;

    let forbidden = is_service && fields.get("sid").is_some();
    require(!forbidden, "C9", Reason::SidForbidden)?;
    let sid = field(fields, "sid", "C9", identifier, Reason::SidInvalid)?;
    require(sid.is_some() || is_service, "C9", Reason::SidMissing)?;

    let membership_ver = field(
        fields,
        "membership_ver",
        "C10",
        Json::unsigned,
        Reason::MembershipVerInvalid,
    )?;
    require(
        membership_ver.is_some() || !is_person,
        "C10",
        Reason::MembershipVerMissing,
    )?;

    let scopes = field(fields, "scopes", "C11", scopes, Reason::ScopesInvalid)?;
    require(
        scopes.is_some() || !is_service,
        "C11",
        Reason::ScopesMissing,
    )?;
    let amr = field(
        fields,
        "amr",
        "C12",
        |v| list(v, is_identifier),
        Reason::AmrInvalid,
    )?;

    let auth_time = field(
        fields,
        "auth_time",
        "C13",
        Json::unsigned,
        Reason::AuthTimeInvalid,
    )?;
    require(
        auth_time.is_some() || !is_person,
        "C13",
        Reason::AuthTimeMissing,
    )?;
    let iat = field(fields, "iat", "C14", Json::unsigned, Reason::IatInvalid)?;
    let iat = present(iat, "C14", Reason::IatMissing)?;
    let nbf = field(fields, "nbf", "C14", Json::unsigned, Reason::NbfInvalid)?;
    let nbf = present(nbf, "C14", Reason::NbfMissing)?;
    let exp = field(fields, "exp", "C14", Json::unsigned, Reason::ExpInvalid)?;
    let exp = present(exp, "C14", Reason::ExpMissing)?;

    let cnf_jkt = field(fields, "cnf", "C15", cnf_jkt, Reason::CnfInvalid)?;

    Ok(AccessToken {
        kid: key_id.to_owned(),
        iss,
        aud,
        sub,
        client_id,
        jti,
        token_use: "access",
        principal_kind: kind,
        tenant_id,
        place_id,
        sid,
        membership_ver,
        auth_time,
        iat,
        nbf,
        exp,
        scopes: scopes.unwrap_or_default(),
        amr: amr.unwrap_or_default(),
        cnf_jkt,
    })
}

fn check_time(token: &AccessToken, policy: &AccessPolicy, now: i64) -> Result<(), Refused> {
    let AccessToken { iat, nbf, exp, .. } = *token;
    require(iat <= nbf, "D1", Reason::TimeOrder)?;
    require(nbf < exp, "D1", Reason::TimeOrder)?;
    // Both are between 0 and 2^53 - 1.
    require(
        exp - iat <= policy.max_lifetime_secs,
        "D2",
        Reason::Lifetime,
    )?;

    let latest = now.saturating_add(policy.clock_skew_secs);
    let earliest = now.saturating_sub(policy.clock_skew_secs);
    require(iat <= latest, "D3", Reason::IatInFuture)?;
    require(nbf <= latest, "D4", Reason::NbfInFuture)?;
    require(exp > earliest, "D5", Reason::Expired)?;
    let signed_in = token.auth_time.is_none_or(|time| time <= latest);
    require(signed_in, "D6", Reason::AuthTimeInFuture)
}

/// A field that may be absent. `null` is not absent.
fn field<T>(
    fields: &Object,
    name: &str,
    rule: &'static str,
    read: impl FnOnce(&Json) -> Option<T>,
    invalid: Reason,
) -> Result<Option<T>, Refused> {
    let Some(value) = fields.get(name) else {
        return Ok(None);
    };
    match read(value) {
        Some(value) => Ok(Some(value)),
        None => refuse(rule, invalid, || None),
    }
}

fn present<T: Default>(
    value: Option<T>,
    rule: &'static str,
    missing: Reason,
) -> Result<T, Refused> {
    match value {
        Some(value) => Ok(value),
        None => refuse(rule, missing, T::default),
    }
}

fn text(value: &Json) -> Option<String> {
    value.text().map(str::to_owned)
}

fn identifier(value: &Json) -> Option<String> {
    text(value).filter(|text| is_identifier(text))
}

fn uuid(value: &Json) -> Option<String> {
    text(value).filter(|text| is_uuid(text))
}

/// Rule C15: `{"jkt": "<43-char canonical base64url SHA-256 thumbprint>"}`, no other fields.
fn cnf_jkt(value: &Json) -> Option<String> {
    let cnf = value.object()?;
    if cnf.len() != 1 {
        return None;
    }
    let jkt = cnf.text("jkt")?;
    (decode(jkt.as_bytes()).is_some_and(|bytes| bytes.len() == 32)).then(|| jkt.to_owned())
}

fn scopes(value: &Json) -> Option<Vec<String>> {
    list(value, is_scope).filter(|scopes| scopes.len() <= MAX_SCOPES)
}

fn list(value: &Json, check: impl Fn(&str) -> bool) -> Option<Vec<String>> {
    let items = value.list()?.iter();
    items
        .map(|item| text(item).filter(|text| check(text)))
        .collect()
}

fn is_identifier(text: &str) -> bool {
    !text.is_empty()
        && !text.bytes().any(|b| b.is_ascii_control())
        && !text.starts_with(' ')
        && !text.ends_with(' ')
}

fn is_uuid(text: &str) -> bool {
    text.len() == 36
        && text.bytes().enumerate().all(|(n, b)| match n {
            8 | 13 | 18 | 23 => b == b'-',
            _ => matches!(b, b'0'..=b'9' | b'a'..=b'f'),
        })
}

/// RFC 6749, section 3.3.
fn is_scope(text: &str) -> bool {
    !text.is_empty()
        && text
            .bytes()
            .all(|b| matches!(b, 0x21 | 0x23..=0x5b | 0x5d..=0x7e))
}
