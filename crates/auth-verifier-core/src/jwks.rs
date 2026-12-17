//! Strict RFC 8037 OKP/Ed25519 JWKS parser and validator.

use std::collections::BTreeMap;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use ed25519_dalek::VerifyingKey;

use crate::error::JwksError;
use crate::json_strict::{DEFAULT_MAX_JSON_DEPTH, StrictValue, parse_strict_json};

/// Maximum allowed byte length of a `kid` string.
pub const MAX_KID_LEN: usize = 128;

const PRIVATE_JWK_FIELDS: &[&str] = &["d", "p", "q", "dp", "dq", "qi", "k", "oth"];

/// Validated immutable set of Ed25519 public verification keys indexed by `kid`.
#[derive(Debug, Clone)]
pub struct Jwks {
    keys: BTreeMap<String, VerifyingKey>,
    generation: Option<u64>,
}

impl Jwks {
    /// Parses and validates a JWKS JSON document containing strictly RFC 8037
    /// public `OKP` / `Ed25519` keys.
    pub fn from_json_bytes(
        bytes: &[u8],
        max_bytes: usize,
        max_keys: usize,
    ) -> Result<Self, JwksError> {
        let root = parse_strict_json(bytes, max_bytes, DEFAULT_MAX_JSON_DEPTH)?;
        Self::from_strict_value(&root, max_keys)
    }

    /// Validates a pre-parsed [`StrictValue`] as a JWKS document.
    pub fn from_strict_value(value: &StrictValue, max_keys: usize) -> Result<Self, JwksError> {
        let obj = value
            .as_object()
            .ok_or(JwksError::InvalidStructure("JWKS root must be a JSON object"))?;

        let generation = match obj.get("generation") {
            None => None,
            Some(v) => Some(v.as_u64_exact().ok_or(JwksError::InvalidStructure(
                "JWKS generation must be a non-negative integer",
            ))?),
        };

        let keys_arr = obj
            .get("keys")
            .and_then(StrictValue::as_array)
            .ok_or(JwksError::InvalidStructure("JWKS must contain a keys array"))?;

        if keys_arr.is_empty() || keys_arr.len() > max_keys {
            return Err(JwksError::InvalidKeyCount);
        }

        let mut keys = BTreeMap::new();
        for entry in keys_arr {
            let (kid, key) = parse_ed25519_jwk(entry)?;
            if keys.contains_key(&kid) {
                return Err(JwksError::DuplicateKid(kid));
            }
            keys.insert(kid, key);
        }

        Ok(Self { keys, generation })
    }

    /// Looks up a validated Ed25519 verification key by `kid`.
    pub fn get(&self, kid: &str) -> Option<&VerifyingKey> {
        self.keys.get(kid)
    }

    /// Number of public verification keys in this snapshot.
    pub fn len(&self) -> usize {
        self.keys.len()
    }

    /// Returns true if the keyset contains no keys (never true for parsed snapshots).
    pub fn is_empty(&self) -> bool {
        self.keys.is_empty()
    }

    /// Optional monotonic generation number carried by the JWKS document.
    pub fn generation(&self) -> Option<u64> {
        self.generation
    }

    /// Checks whether a candidate incoming JWKS is compatible with this snapshot's
    /// optional monotonic generation counter.
    ///
    /// Rejects regressing generations, rejects stripping generation tracking from
    /// an already-versioned snapshot, and rejects equal generation numbers whose
    /// key material differs from the active snapshot.
    pub fn check_monotonic_upgrade(&self, incoming: &Self) -> Result<(), JwksError> {
        match (self.generation, incoming.generation) {
            (Some(_), None) => return Err(JwksError::ConflictingGeneration),
            (Some(current_gen), Some(incoming_gen)) => {
                if incoming_gen < current_gen {
                    return Err(JwksError::ConflictingGeneration);
                }
                if incoming_gen == current_gen && !self.same_key_material(incoming) {
                    return Err(JwksError::ConflictingGeneration);
                }
            }
            (None, _) => {}
        }
        Ok(())
    }

    /// Exact comparison of `(kid -> public key bytes)` material.
    pub fn same_key_material(&self, other: &Self) -> bool {
        if self.keys.len() != other.keys.len() {
            return false;
        }
        self.keys.iter().all(|(kid, key)| {
            other
                .keys
                .get(kid)
                .is_some_and(|other_key| other_key.as_bytes() == key.as_bytes())
        })
    }
}

pub(crate) fn validate_bounded_id(s: &str, max_len: usize) -> bool {
    !s.is_empty()
        && s.len() <= max_len
        && !s.bytes().any(|b| b < 0x20 || b == 0x7f)
}

pub(crate) fn decode_canonical_base64url(input: &str) -> Option<Vec<u8>> {
    if input.is_empty() {
        return None;
    }
    if !input
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
    {
        return None;
    }
    let decoded = URL_SAFE_NO_PAD.decode(input).ok()?;
    // Enforce exact canonical encoding (rejects non-canonical trailing bits).
    if URL_SAFE_NO_PAD.encode(&decoded) != input {
        return None;
    }
    Some(decoded)
}

fn parse_ed25519_jwk(entry: &StrictValue) -> Result<(String, VerifyingKey), JwksError> {
    let obj = entry
        .as_object()
        .ok_or(JwksError::InvalidKey("JWK entry must be a JSON object"))?;

    // Reject private key material immediately.
    for forbidden in PRIVATE_JWK_FIELDS {
        if obj.contains_key(*forbidden) {
            return Err(JwksError::InvalidKey("private key fields are forbidden in JWKS"));
        }
    }

    let kty = obj
        .get("kty")
        .and_then(StrictValue::as_str)
        .ok_or(JwksError::InvalidKey("missing or non-string kty"))?;
    if kty != "OKP" {
        return Err(JwksError::InvalidKey("kty must be OKP"));
    }

    let crv = obj
        .get("crv")
        .and_then(StrictValue::as_str)
        .ok_or(JwksError::InvalidKey("missing or non-string crv"))?;
    if crv != "Ed25519" {
        return Err(JwksError::InvalidKey("crv must be Ed25519"));
    }

    let kid = obj
        .get("kid")
        .and_then(StrictValue::as_str)
        .ok_or(JwksError::InvalidKey("missing or non-string kid"))?;
    if !validate_bounded_id(kid, MAX_KID_LEN) {
        return Err(JwksError::InvalidKey("kid is empty, too long, or contains control bytes"));
    }

    if let Some(use_val) = obj.get("use") {
        let u = use_val
            .as_str()
            .ok_or(JwksError::InvalidKey("use must be a string"))?;
        if u != "sig" {
            return Err(JwksError::InvalidKey("use must be sig"));
        }
    }

    if let Some(alg_val) = obj.get("alg") {
        let a = alg_val
            .as_str()
            .ok_or(JwksError::InvalidKey("alg must be a string"))?;
        if a != "EdDSA" {
            return Err(JwksError::InvalidKey("alg must be EdDSA"));
        }
    }

    if let Some(key_ops_val) = obj.get("key_ops") {
        let ops = key_ops_val
            .as_array()
            .ok_or(JwksError::InvalidKey("key_ops must be an array"))?;
        if ops.len() != 1 || ops[0].as_str() != Some("verify") {
            return Err(JwksError::InvalidKey("key_ops must be [\"verify\"]"));
        }
    }

    let x_str = obj
        .get("x")
        .and_then(StrictValue::as_str)
        .ok_or(JwksError::InvalidKey("missing or non-string x coordinate"))?;
    let x_bytes = decode_canonical_base64url(x_str)
        .ok_or(JwksError::InvalidKey("x must be canonical base64url without padding"))?;
    let key_bytes: [u8; 32] = x_bytes
        .try_into()
        .map_err(|_| JwksError::InvalidKey("x must decode to exactly 32 bytes"))?;

    let verifying_key =
        VerifyingKey::from_bytes(&key_bytes).map_err(|_| JwksError::InvalidPublicKey)?;

    if verifying_key.is_weak() {
        return Err(JwksError::InvalidPublicKey);
    }

    Ok((kid.to_owned(), verifying_key))
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn valid_x_b64() -> String {
        let sk = SigningKey::from_bytes(&[7u8; 32]);
        URL_SAFE_NO_PAD.encode(sk.verifying_key().as_bytes())
    }

    #[test]
    fn accepts_valid_ed25519_jwks() {
        let x = valid_x_b64();
        let json = format!(
            r#"{{"generation":1,"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","use":"sig","alg":"EdDSA","key_ops":["verify"],"x":"{x}"}}]}}"#
        );
        let jwks = Jwks::from_json_bytes(json.as_bytes(), 8192, 16).expect("valid jwks");
        assert_eq!(jwks.len(), 1);
        assert_eq!(jwks.generation(), Some(1));
        assert!(jwks.get("k1").is_some());
    }

    #[test]
    fn rejects_private_d_field() {
        let x = valid_x_b64();
        let json = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}","d":"{x}"}}]}}"#
        );
        let err = Jwks::from_json_bytes(json.as_bytes(), 8192, 16).unwrap_err();
        assert!(matches!(err, JwksError::InvalidKey(_)));
    }

    #[test]
    fn rejects_duplicate_kid() {
        let x = valid_x_b64();
        let json = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}"}},{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}"}}]}}"#
        );
        let err = Jwks::from_json_bytes(json.as_bytes(), 8192, 16).unwrap_err();
        assert_eq!(err, JwksError::DuplicateKid("k1".to_owned()));
    }

    #[test]
    fn rejects_weak_small_order_point() {
        // Identity point (1, 0, ..., 0) is a weak small-order point on Ed25519.
        let mut weak = [0u8; 32];
        weak[0] = 1;
        let x = URL_SAFE_NO_PAD.encode(weak);
        let json = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"w1","x":"{x}"}}]}}"#);
        let err = Jwks::from_json_bytes(json.as_bytes(), 8192, 16).unwrap_err();
        assert_eq!(err, JwksError::InvalidPublicKey);
    }

    #[test]
    fn rejects_ed448_and_bad_ops() {
        let x = valid_x_b64();
        let ed448 = format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed448","kid":"k1","x":"{x}"}}]}}"#);
        assert!(Jwks::from_json_bytes(ed448.as_bytes(), 8192, 16).is_err());

        let sign_op = format!(
            r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","key_ops":["sign"],"x":"{x}"}}]}}"#
        );
        assert!(Jwks::from_json_bytes(sign_op.as_bytes(), 8192, 16).is_err());
    }

    #[test]
    fn rejects_stripping_generation_from_versioned_jwks() {
        let x = valid_x_b64();
        let versioned = format!(
            r#"{{"generation":2,"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}"}}]}}"#
        );
        let unversioned =
            format!(r#"{{"keys":[{{"kty":"OKP","crv":"Ed25519","kid":"k1","x":"{x}"}}]}}"#);
        let current = Jwks::from_json_bytes(versioned.as_bytes(), 8192, 16).expect("versioned");
        let incoming =
            Jwks::from_json_bytes(unversioned.as_bytes(), 8192, 16).expect("unversioned");

        assert_eq!(
            current.check_monotonic_upgrade(&incoming),
            Err(JwksError::ConflictingGeneration)
        );
        // Upgrading from unversioned to versioned remains allowed.
        assert!(incoming.check_monotonic_upgrade(&current).is_ok());
    }
}
