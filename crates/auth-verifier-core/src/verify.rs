//! Strict Ed25519 (`EdDSA`) `at+jwt` verification and verified claims projection.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::Signature;
use serde::Serialize;

use crate::error::VerifyError;
use crate::json_strict::{DEFAULT_MAX_JSON_DEPTH, StrictValue, parse_strict_json};
use crate::jwks::{Jwks, MAX_KID_LEN, decode_canonical_base64url, validate_bounded_id};
use crate::policy::Policy;

/// Schema version embedded in every serialized [`VerifiedClaims`] output.
pub const VERIFIED_CLAIMS_SCHEMA_VERSION: u32 = 1;
/// Published maximum UTF-8 JSON output byte length for verified claims.
pub const MAX_VERIFIED_OUTPUT_BYTES: usize = 16 * 1024;

const MAX_HEADER_FIELDS: usize = 16;
const MAX_CLAIM_STR_LEN: usize = 256;
const MAX_TENANT_OR_SID_LEN: usize = 128;
const MAX_PURPOSE_LEN: usize = 64;
const MAX_AUDIENCES: usize = 16;
const MAX_SCOPES: usize = 64;
const MAX_SCOPE_LEN: usize = 128;

const FORBIDDEN_HEADER_PARAMS: &[&str] = &[
    "jwk",
    "jku",
    "x5u",
    "x5c",
    "x5t",
    "x5t#S256",
    "crit",
    "b64",
    "zip",
    "enc",
    "cty",
];

const FORBIDDEN_ID_TOKEN_CLAIMS: &[&str] = &["nonce", "at_hash", "c_hash"];

/// Bounded, strictly typed projection of verified `at+jwt` claims.
///
/// Only explicitly validated fields are projected; unverified claims, raw tokens,
/// and arbitrary payload fields are never copied into this structure.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct VerifiedClaims {
    /// Fixed output schema version (`1`).
    pub schema_version: u32,
    /// Signing key ID used to verify the token.
    pub kid: String,
    /// Verified token issuer.
    pub iss: String,
    /// Verified audience list (always normalized to an array).
    pub aud: Vec<String>,
    /// Verified subject identifier.
    pub sub: String,
    /// Verified OAuth 2.0 client identifier.
    pub client_id: String,
    /// Verified unique token identifier.
    pub jti: String,
    /// Issued-at UTC Unix timestamp (seconds).
    pub iat: i64,
    /// Not-before UTC Unix timestamp (seconds).
    pub nbf: i64,
    /// Expiration UTC Unix timestamp (seconds).
    pub exp: i64,
    /// Optional verified tenant identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tenant: Option<String>,
    /// Optional verified session identifier.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sid: Option<String>,
    /// Optional verified token purpose.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub purpose: Option<String>,
    /// Normalized unique scopes granted to this token.
    pub scopes: Vec<String>,
}

impl VerifiedClaims {
    /// Serializes the verified claims into bounded compact UTF-8 JSON without NUL bytes.
    pub fn to_json_bytes(&self) -> Result<Vec<u8>, VerifyError> {
        let bytes = serde_json::to_vec(self).map_err(|_| VerifyError::OutputTooLarge)?;
        if bytes.len() > MAX_VERIFIED_OUTPUT_BYTES || bytes.contains(&0) {
            return Err(VerifyError::OutputTooLarge);
        }
        Ok(bytes)
    }
}

/// Verifies an Ed25519 (`EdDSA`) `at+jwt` compact token against a validated [`Jwks`]
/// and [`Policy`] at the given UTC Unix timestamp (`now_unix`, seconds).
pub fn verify_jwt(
    token_bytes: &[u8],
    jwks: &Jwks,
    policy: &Policy,
    now_unix: i64,
) -> Result<VerifiedClaims, VerifyError> {
    if token_bytes.is_empty()
        || token_bytes.len() > policy.max_token_bytes
        || token_bytes.len() >= isize::MAX as usize
    {
        return Err(VerifyError::TokenSizeOutOfBounds);
    }

    // Compact JWS must be strictly ASCII and consist of exactly 3 dot-separated segments.
    let token_str = std::str::from_utf8(token_bytes).map_err(|_| VerifyError::MalformedStructure)?;
    let (signing_input, sig_b64) = token_str
        .rsplit_once('.')
        .ok_or(VerifyError::MalformedStructure)?;
    let (header_b64, payload_b64) = signing_input
        .split_once('.')
        .ok_or(VerifyError::MalformedStructure)?;
    if payload_b64.contains('.') || header_b64.is_empty() || payload_b64.is_empty() || sig_b64.is_empty() {
        return Err(VerifyError::MalformedStructure);
    }

    let header_bytes =
        decode_canonical_base64url(header_b64).ok_or(VerifyError::InvalidBase64Url)?;
    let payload_bytes =
        decode_canonical_base64url(payload_b64).ok_or(VerifyError::InvalidBase64Url)?;
    let sig_bytes = decode_canonical_base64url(sig_b64).ok_or(VerifyError::InvalidBase64Url)?;
    let sig_arr: [u8; 64] = sig_bytes
        .try_into()
        .map_err(|_| VerifyError::InvalidSignature)?;
    let signature = Signature::from_bytes(&sig_arr);

    // Parse and strictly validate protected header before signature verification.
    let header_val = parse_strict_json(&header_bytes, policy.max_token_bytes, DEFAULT_MAX_JSON_DEPTH)
        .map_err(VerifyError::HeaderJson)?;
    let kid = validate_header(&header_val)?;

    // Look up public key strictly by kid from the trusted policy JWKS.
    let verifying_key = jwks.get(&kid).ok_or(VerifyError::UnknownKeyId)?;

    // Verify exact original ASCII signing input bytes with strict Ed25519 verification.
    verifying_key
        .verify_strict(signing_input.as_bytes(), &signature)
        .map_err(|_| VerifyError::InvalidSignature)?;

    // Parse and strictly validate payload claims only after cryptographic authenticity is proven.
    let payload_val =
        parse_strict_json(&payload_bytes, policy.max_token_bytes, DEFAULT_MAX_JSON_DEPTH)
            .map_err(VerifyError::PayloadJson)?;
    validate_claims(&payload_val, kid, policy, now_unix)
}

fn validate_header(header: &StrictValue) -> Result<String, VerifyError> {
    let obj = header
        .as_object()
        .ok_or(VerifyError::InvalidHeader("protected header must be a JSON object"))?;
    if obj.len() > MAX_HEADER_FIELDS {
        return Err(VerifyError::InvalidHeader("too many protected header fields"));
    }

    for forbidden in FORBIDDEN_HEADER_PARAMS {
        if obj.contains_key(*forbidden) {
            return Err(VerifyError::InvalidHeader(
                "forbidden header parameter (jwk/jku/x5u/x5c/crit/b64/zip/enc/cty)",
            ));
        }
    }

    let typ = obj
        .get("typ")
        .and_then(StrictValue::as_str)
        .ok_or(VerifyError::InvalidHeader("missing or non-string typ"))?;
    if typ != "at+jwt" {
        return Err(VerifyError::InvalidHeader("typ must be exactly at+jwt"));
    }

    let alg = obj
        .get("alg")
        .and_then(StrictValue::as_str)
        .ok_or(VerifyError::InvalidHeader("missing or non-string alg"))?;
    if alg != "EdDSA" {
        return Err(VerifyError::InvalidHeader("alg must be exactly EdDSA"));
    }

    let kid = obj
        .get("kid")
        .and_then(StrictValue::as_str)
        .ok_or(VerifyError::InvalidHeader("missing or non-string kid"))?;
    if !validate_bounded_id(kid, MAX_KID_LEN) {
        return Err(VerifyError::InvalidHeader("invalid kid format or length"));
    }

    Ok(kid.to_owned())
}

fn validate_claims(
    payload: &StrictValue,
    kid: String,
    policy: &Policy,
    now_unix: i64,
) -> Result<VerifiedClaims, VerifyError> {
    let obj = payload
        .as_object()
        .ok_or(VerifyError::InvalidClaim("payload must be a JSON object"))?;

    for forbidden in FORBIDDEN_ID_TOKEN_CLAIMS {
        if obj.contains_key(*forbidden) {
            return Err(VerifyError::InvalidClaim(
                "ID-token specific claim is forbidden in access tokens",
            ));
        }
    }

    // Issuer exact match
    let iss = obj
        .get("iss")
        .and_then(StrictValue::as_str)
        .ok_or(VerifyError::InvalidClaim("missing or non-string iss"))?;
    if iss != policy.issuer {
        return Err(VerifyError::IssuerMismatch);
    }

    // Audience shape and intended API audience match
    let aud = validate_audience(obj, policy)?;

    // Required identity and token identifiers
    let sub = req_claim_str(obj, "sub", MAX_CLAIM_STR_LEN)?;
    let client_id = req_claim_str(obj, "client_id", MAX_CLAIM_STR_LEN)?;
    let jti = req_claim_str(obj, "jti", MAX_CLAIM_STR_LEN)?;

    // Required integer UTC timestamps with checked arithmetic
    let iat = req_timestamp(obj, "iat")?;
    let nbf = req_timestamp(obj, "nbf")?;
    let exp = req_timestamp(obj, "exp")?;

    validate_time_bounds(iat, nbf, exp, now_unix, policy)?;

    // Optional bounded claims
    let tenant = opt_claim_str(obj, "tenant", MAX_TENANT_OR_SID_LEN)?;
    if let Some(expected_tenant) = &policy.required_tenant {
        if tenant.as_deref() != Some(expected_tenant.as_str()) {
            return Err(VerifyError::TenantMismatch);
        }
    }

    let sid = opt_claim_str(obj, "sid", MAX_TENANT_OR_SID_LEN)?;

    let purpose = opt_claim_str(obj, "purpose", MAX_PURPOSE_LEN)?;
    if let Some(expected_purpose) = &policy.required_purpose {
        if purpose.as_deref() != Some(expected_purpose.as_str()) {
            return Err(VerifyError::PurposeMismatch);
        }
    }

    let scopes = parse_scopes(obj)?;

    Ok(VerifiedClaims {
        schema_version: VERIFIED_CLAIMS_SCHEMA_VERSION,
        kid,
        iss: iss.to_owned(),
        aud,
        sub,
        client_id,
        jti,
        iat,
        nbf,
        exp,
        tenant,
        sid,
        purpose,
        scopes,
    })
}

fn validate_audience(
    obj: &BTreeMap<String, StrictValue>,
    policy: &Policy,
) -> Result<Vec<String>, VerifyError> {
    let aud_val = obj
        .get("aud")
        .ok_or(VerifyError::InvalidClaim("missing aud claim"))?;

    let aud_list = match aud_val {
        StrictValue::String(single) => {
            if !validate_bounded_id(single, 512) {
                return Err(VerifyError::InvalidClaim("invalid aud string"));
            }
            vec![single.clone()]
        }
        StrictValue::Array(items) => {
            if items.is_empty() || items.len() > MAX_AUDIENCES {
                return Err(VerifyError::InvalidClaim("aud array empty or too large"));
            }
            if items.len() > 1 && !policy.allow_multiple_audiences {
                return Err(VerifyError::AudienceMismatch);
            }
            let mut seen = BTreeSet::new();
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let s = item
                    .as_str()
                    .ok_or(VerifyError::InvalidClaim("aud array elements must be strings"))?;
                if !validate_bounded_id(s, 512) {
                    return Err(VerifyError::InvalidClaim("invalid aud element"));
                }
                if !seen.insert(s) {
                    return Err(VerifyError::InvalidClaim("duplicate element in aud array"));
                }
                out.push(s.to_owned());
            }
            out
        }
        _ => return Err(VerifyError::InvalidClaim("aud must be string or array of strings")),
    };

    if !aud_list.iter().any(|a| a == &policy.audience) {
        return Err(VerifyError::AudienceMismatch);
    }

    Ok(aud_list)
}

fn validate_time_bounds(
    iat: i64,
    nbf: i64,
    exp: i64,
    now_unix: i64,
    policy: &Policy,
) -> Result<(), VerifyError> {
    if iat < 0 || nbf < 0 || exp < 0 || now_unix < 0 {
        return Err(VerifyError::InvalidTimestamps);
    }
    if iat > nbf || nbf >= exp {
        return Err(VerifyError::InvalidTimestamps);
    }

    let lifetime = exp.checked_sub(iat).ok_or(VerifyError::InvalidTimestamps)?;
    let max_lifetime = i64::try_from(policy.max_token_lifetime_secs)
        .map_err(|_| VerifyError::InvalidTimestamps)?;
    if lifetime > max_lifetime {
        return Err(VerifyError::LifetimeExceeded);
    }

    let skew = i64::try_from(policy.clock_skew_secs).map_err(|_| VerifyError::InvalidTimestamps)?;
    let now_plus_skew = now_unix.checked_add(skew).ok_or(VerifyError::InvalidTimestamps)?;
    let now_minus_skew = now_unix.checked_sub(skew).ok_or(VerifyError::InvalidTimestamps)?;

    if iat > now_plus_skew {
        return Err(VerifyError::IssuedInFuture);
    }
    if nbf > now_plus_skew {
        return Err(VerifyError::NotYetValid);
    }
    if now_minus_skew >= exp {
        return Err(VerifyError::Expired);
    }

    Ok(())
}

fn req_timestamp(
    obj: &BTreeMap<String, StrictValue>,
    name: &'static str,
) -> Result<i64, VerifyError> {
    let val = obj
        .get(name)
        .ok_or(VerifyError::InvalidClaim("missing required timestamp claim"))?;
    val.as_i64_exact()
        .filter(|t| *t >= 0)
        .ok_or(VerifyError::InvalidClaim("timestamp claim must be a non-negative integer"))
}

fn req_claim_str(
    obj: &BTreeMap<String, StrictValue>,
    name: &'static str,
    max_len: usize,
) -> Result<String, VerifyError> {
    let s = obj
        .get(name)
        .and_then(StrictValue::as_str)
        .ok_or(VerifyError::InvalidClaim("missing or non-string required claim"))?;
    if !validate_bounded_id(s, max_len) {
        return Err(VerifyError::InvalidClaim("required claim empty, too long, or invalid"));
    }
    Ok(s.to_owned())
}

fn opt_claim_str(
    obj: &BTreeMap<String, StrictValue>,
    name: &'static str,
    max_len: usize,
) -> Result<Option<String>, VerifyError> {
    match obj.get(name) {
        None => Ok(None),
        Some(v) => {
            let s = v
                .as_str()
                .ok_or(VerifyError::InvalidClaim("optional string claim has invalid type"))?;
            if !validate_bounded_id(s, max_len) {
                return Err(VerifyError::InvalidClaim(
                    "optional string claim empty, too long, or invalid",
                ));
            }
            Ok(Some(s.to_owned()))
        }
    }
}

fn parse_scopes(obj: &BTreeMap<String, StrictValue>) -> Result<Vec<String>, VerifyError> {
    let has_scope = obj.contains_key("scope");
    let has_scopes = obj.contains_key("scopes");
    if has_scope && has_scopes {
        return Err(VerifyError::InvalidClaim(
            "ambiguous token containing both scope and scopes",
        ));
    }

    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    if let Some(scope_val) = obj.get("scope") {
        let s = scope_val
            .as_str()
            .ok_or(VerifyError::InvalidClaim("scope must be a string"))?;
        if !s.is_empty() {
            for part in s.split(' ') {
                if part.is_empty()
                    || part.len() > MAX_SCOPE_LEN
                    || !validate_bounded_id(part, MAX_SCOPE_LEN)
                    || part.bytes().any(|b| b.is_ascii_whitespace())
                {
                    return Err(VerifyError::InvalidClaim("invalid scope token"));
                }
                if !seen.insert(part.to_owned()) {
                    return Err(VerifyError::InvalidClaim("duplicate scope token"));
                }
                if out.len() >= MAX_SCOPES {
                    return Err(VerifyError::InvalidClaim("too many scopes"));
                }
                out.push(part.to_owned());
            }
        }
    } else if let Some(scopes_val) = obj.get("scopes") {
        let arr = scopes_val
            .as_array()
            .ok_or(VerifyError::InvalidClaim("scopes must be an array"))?;
        if arr.len() > MAX_SCOPES {
            return Err(VerifyError::InvalidClaim("too many scopes"));
        }
        for item in arr {
            let part = item
                .as_str()
                .ok_or(VerifyError::InvalidClaim("scopes elements must be strings"))?;
            if !validate_bounded_id(part, MAX_SCOPE_LEN)
                || part.bytes().any(|b| b.is_ascii_whitespace())
            {
                return Err(VerifyError::InvalidClaim("invalid scope element"));
            }
            if !seen.insert(part.to_owned()) {
                return Err(VerifyError::InvalidClaim("duplicate scope element"));
            }
            out.push(part.to_owned());
        }
    }

    Ok(out)
}
