//! Public keys and key sets, rules S1 to S7 of the contract.

use std::collections::BTreeMap;

use ed25519_dalek::{Signature, VerifyingKey};

use crate::json::{Json, Object, parse_loose};
use crate::reason::{Reason, Refused};
use crate::refuse::{refuse, require, usable};
use crate::signed::{decode, is_algorithm, is_kid};

const MAX_JWKS_BYTES: usize = 256 * 1024;
const MAX_KEYS: usize = 64;
const PRIVATE_PARTS: [&str; 8] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k"];

/// An Ed25519 public key that is safe to check signatures with.
///
/// A key of small order cannot be created: anybody could sign for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PublicKey(VerifyingKey);

impl PublicKey {
    /// Takes the 32 bytes of RFC 8032. Refuses bytes that are not a point of the curve, are a
    /// point of small order, or write the point in a second way.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Refused> {
        // The library would accept a larger number and reduce it.
        require(is_below_field_prime(bytes), "S5", Reason::JwksInvalidKey)?;
        match VerifyingKey::from_bytes(bytes) {
            Ok(key) => {
                require(!key.is_weak(), "S5", Reason::JwksInvalidKey)?;
                Ok(Self(key))
            }
            Err(_) => refuse("S5", Reason::JwksInvalidKey, || {
                Self(VerifyingKey::default())
            }),
        }
    }

    /// The 32 bytes of RFC 8032.
    pub fn to_bytes(self) -> [u8; 32] {
        self.0.to_bytes()
    }

    /// Rule K2. The strict check also refuses an `R` of small order.
    pub(crate) fn verify(self, message: &[u8], signature: &[u8]) -> bool {
        Signature::from_slice(signature)
            .is_ok_and(|signature| self.0.verify_strict(message, &signature).is_ok())
    }
}

/// The keys of a JWK Set that can check access tokens.
///
/// Give a verifier only the set for access tokens. The set for ID tokens is published at
/// another address and looks the same, so this type cannot tell them apart.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeySet {
    keys: BTreeMap<String, PublicKey>,
    generation: Option<i64>,
}

impl KeySet {
    /// Reads a JWK Set. Keys of other types are skipped. A set with a broken, weak, private
    /// or repeated key is refused as a whole.
    pub fn from_json(bytes: &[u8]) -> Result<Self, Refused> {
        require(bytes.len() <= MAX_JWKS_BYTES, "S1", Reason::JwksJson)?;
        let document = parse_loose(bytes, Reason::JwksJson)?;

        let list = document
            .get("keys")
            .and_then(Json::list)
            .unwrap_or_default();
        require(
            (1..=MAX_KEYS).contains(&list.len()),
            "S2",
            Reason::JwksStructure,
        )?;
        let entries: Vec<&Object> = list.iter().filter_map(Json::object).collect();
        require(entries.len() == list.len(), "S2", Reason::JwksStructure)?;
        let generation = document.get("generation").map(Json::unsigned);
        require(generation != Some(None), "S2", Reason::JwksStructure)?;

        let has_private_part = |key: &&Object| PRIVATE_PARTS.iter().any(|p| key.get(p).is_some());
        require(
            !entries.iter().any(has_private_part),
            "S3",
            Reason::JwksPrivateKey,
        )?;

        // Rule by rule, each for all keys, so that the reason does not depend on their order.
        let mut good = Vec::new();
        for entry in entries
            .into_iter()
            .filter(|entry| is_for_access_tokens(entry))
        {
            let kid = entry.text("kid").unwrap_or_default();
            require(is_kid(kid), "S5", Reason::JwksInvalidKey)?;
            let x = entry.text("x").and_then(|x| decode(x.as_bytes()));
            let key = match x.and_then(|x| <[u8; 32]>::try_from(x).ok()) {
                Some(x) => PublicKey::from_bytes(&x)?,
                None => refuse("S5", Reason::JwksInvalidKey, || {
                    PublicKey(VerifyingKey::default())
                })?,
            };
            good.push((kid.to_owned(), key));
        }
        let mut keys = BTreeMap::new();
        for (kid, key) in good {
            let repeated = keys.insert(kid, key).is_some();
            require(!repeated, "S6", Reason::JwksDuplicateKid)?;
        }
        require(!keys.is_empty(), "S7", Reason::JwksNoKey)?;
        Ok(Self {
            keys,
            generation: generation.flatten(),
        })
    }

    /// The key with this id.
    pub fn get(&self, kid: &str) -> Option<PublicKey> {
        self.keys.get(kid).copied()
    }

    /// Ids of all keys.
    pub fn kids(&self) -> impl Iterator<Item = &str> {
        self.keys.keys().map(String::as_str)
    }

    /// The number of this edition of the set, if the issuer counts them.
    pub fn generation(&self) -> Option<i64> {
        self.generation
    }

    /// Rule S8, whether `next` may take the place of this set: its generation must not be lower or
    /// absent, and the same generation must have the same keys.
    pub fn may_be_replaced_by(&self, next: &Self) -> bool {
        match (self.generation, next.generation) {
            (None, _) => true,
            (Some(_), None) => false,
            (Some(current), Some(incoming)) => {
                incoming > current || (incoming == current && self.keys == next.keys)
            }
        }
    }
}

/// Whether the number without the sign bit is below 2^255 - 19.
fn is_below_field_prime(bytes: &[u8; 32]) -> bool {
    let [lowest, middle @ .., highest] = bytes;
    *lowest < 0xed || highest & 0x7f != 0x7f || middle.iter().any(|byte| *byte != 0xff)
}

/// Rule S4.
fn is_for_access_tokens(key: &Object) -> bool {
    let absent_or = |name: &str, check: &dyn Fn(&Json) -> bool| key.get(name).is_none_or(check);
    usable(key.text("kty") == Some("OKP"))
        && usable(key.text("crv") == Some("Ed25519"))
        && usable(absent_or("alg", &|alg| {
            alg.text().is_some_and(is_algorithm)
        }))
        && usable(absent_or("use", &|key_use| key_use.text() == Some("sig")))
        && usable(absent_or(
            "key_ops",
            &|ops| matches!(ops.list(), Some([only]) if only.text() == Some("verify")),
        ))
}
