//! Public keys and key sets, rules S1 to S8 of the contract.

use std::collections::BTreeMap;
use std::fmt;
use std::sync::Arc;

use aws_lc_rs::signature::{self, ParsedPublicKey, VerificationAlgorithm};

use crate::json::{Json, Object, parse_loose};
use crate::reason::{Reason, Refused};
use crate::refuse::{refuse, require, usable};
use crate::signed::{decode, is_kid};

const MAX_JWKS_BYTES: usize = 256 * 1024;
const MAX_KEYS: usize = 64;
const PRIVATE_PARTS: [&str; 9] = ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"];

/// Encodings of the Ed25519 points of small order, with the sign bit cleared.
const SMALL_ORDER: [[u8; 32]; 7] = [
    [0; 32],
    [
        1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        0, 0,
    ],
    [
        0x26, 0xe8, 0x95, 0x8f, 0xc2, 0xb2, 0x27, 0xb0, 0x45, 0xc3, 0xf4, 0x89, 0xf2, 0xef, 0x98,
        0xf0, 0xd5, 0xdf, 0xac, 0x05, 0xd3, 0xc6, 0x33, 0x39, 0xb1, 0x38, 0x02, 0x88, 0x6d, 0x53,
        0xfc, 0x05,
    ],
    [
        0xc7, 0x17, 0x6a, 0x70, 0x3d, 0x4d, 0xd8, 0x4f, 0xba, 0x3c, 0x0b, 0x76, 0x0d, 0x10, 0x67,
        0x0f, 0x2a, 0x20, 0x53, 0xfa, 0x2c, 0x39, 0xcc, 0xc6, 0x4e, 0xc7, 0xfd, 0x77, 0x92, 0xac,
        0x03, 0x7a,
    ],
    [
        0xec, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xed, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
    [
        0xee, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        0xff, 0x7f,
    ],
];

/// Signature algorithm of a token and its public key.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Algorithm {
    /// Ed25519 (`EdDSA` or `Ed25519` in JWS/JWK, RFC 8037 and RFC 9864).
    Ed25519,
    /// ML-DSA-44 (`ML-DSA-44` in JWS/JWK, RFC 9964 and FIPS 204).
    MlDsa44,
    /// ML-DSA-65 (`ML-DSA-65` in JWS/JWK, RFC 9964 and FIPS 204).
    MlDsa65,
}

impl Algorithm {
    /// Reads a JWS/JWK `alg` name. Both `EdDSA` and `Ed25519` mean Ed25519.
    pub fn from_jws_alg(name: &str) -> Option<Self> {
        match name {
            "EdDSA" | "Ed25519" => Some(Self::Ed25519),
            "ML-DSA-44" => Some(Self::MlDsa44),
            "ML-DSA-65" => Some(Self::MlDsa65),
            _ => None,
        }
    }

    /// Canonical JWS/JWK algorithm name.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519 => "Ed25519",
            Self::MlDsa44 => "ML-DSA-44",
            Self::MlDsa65 => "ML-DSA-65",
        }
    }

    /// Expected length of the raw public key in bytes.
    pub const fn public_key_len(self) -> usize {
        match self {
            Self::Ed25519 => 32,
            Self::MlDsa44 => 1312,
            Self::MlDsa65 => 1952,
        }
    }

    /// Expected length of the raw signature in bytes.
    pub const fn signature_len(self) -> usize {
        match self {
            Self::Ed25519 => 64,
            Self::MlDsa44 => 2420,
            Self::MlDsa65 => 3309,
        }
    }

    fn aws_lc(self) -> &'static dyn VerificationAlgorithm {
        match self {
            Self::Ed25519 => &signature::ED25519,
            Self::MlDsa44 => &signature::ML_DSA_44,
            Self::MlDsa65 => &signature::ML_DSA_65,
        }
    }
}

struct KeyData {
    algorithm: Algorithm,
    parsed: ParsedPublicKey,
}

/// A public key that is safe to check signatures with.
///
/// An Ed25519 key of small order cannot be created: anybody could sign for it.
#[derive(Clone)]
pub struct PublicKey(Arc<KeyData>);

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PublicKey")
            .field("algorithm", &self.0.algorithm)
            .field("bytes_len", &self.0.parsed.as_ref().len())
            .finish()
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.0.algorithm == other.0.algorithm
            && self.0.parsed.as_ref() == other.0.parsed.as_ref()
    }
}

impl Eq for PublicKey {}

impl PublicKey {
    /// Takes the 32 bytes of an Ed25519 key (RFC 8032). Refuses bytes that are not a point
    /// of the curve, are a point of small order, or write the point in a second way.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, Refused> {
        Self::from_raw(Algorithm::Ed25519, bytes)
    }

    /// Takes raw public key bytes for `algorithm` (32 bytes for Ed25519, 1312 for ML-DSA-44,
    /// 1952 for ML-DSA-65). DER-encoded SPKI keys are refused.
    pub fn from_raw(algorithm: Algorithm, bytes: &[u8]) -> Result<Self, Refused> {
        require(
            bytes.len() == algorithm.public_key_len(),
            "S5",
            Reason::JwksInvalidKey,
        )?;
        if algorithm == Algorithm::Ed25519 {
            if let Ok(raw) = <[u8; 32]>::try_from(bytes) {
                require(is_below_field_prime(&raw), "S5", Reason::JwksInvalidKey)?;
                require(!is_small_order(&raw), "S5", Reason::JwksInvalidKey)?;
                require(is_ed25519_curve_point(&raw), "S5", Reason::JwksInvalidKey)?;
            }
        }
        let parsed = ParsedPublicKey::new(algorithm.aws_lc(), bytes).map_err(|_| Refused {
            reason: Reason::JwksInvalidKey,
            rule: "S5",
        })?;
        Ok(Self(Arc::new(KeyData { algorithm, parsed })))
    }

    /// The signature algorithm of this key.
    pub fn algorithm(&self) -> Algorithm {
        self.0.algorithm
    }

    /// The raw public key bytes.
    pub fn as_bytes(&self) -> &[u8] {
        self.0.parsed.as_ref()
    }

    /// Rule K2. Checks the signature length, refuses an Ed25519 `R` of small order, and
    /// verifies the signature with AWS-LC.
    pub(crate) fn verify(&self, message: &[u8], signature: &[u8]) -> bool {
        if signature.len() != self.0.algorithm.signature_len() {
            return false;
        }
        if self.0.algorithm == Algorithm::Ed25519 {
            let Ok(r) = <[u8; 32]>::try_from(&signature[..32]) else {
                return false;
            };
            if is_small_order(&r) {
                return false;
            }
        }
        self.0.parsed.verify_sig(message, signature).is_ok()
    }

    /// Only used by the rule-switch test crate when an S5 refusal is switched off.
    fn placeholder(algorithm: Algorithm) -> Self {
        let mut bytes = vec![0u8; algorithm.public_key_len()];
        if algorithm == Algorithm::Ed25519 {
            bytes[0] = 3;
        }
        let parsed = ParsedPublicKey::new(algorithm.aws_lc(), &bytes)
            .expect("placeholder has valid length");
        Self(Arc::new(KeyData { algorithm, parsed }))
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
        for entry in entries {
            let Some(algorithm) = key_algorithm(entry) else {
                continue;
            };
            let kid = entry.text("kid").unwrap_or_default();
            require(is_kid(kid), "S5", Reason::JwksInvalidKey)?;
            let material_field = match algorithm {
                Algorithm::Ed25519 => "x",
                Algorithm::MlDsa44 | Algorithm::MlDsa65 => "pub",
            };
            let decoded = entry.text(material_field).and_then(|v| decode(v.as_bytes()));
            let key = match decoded {
                Some(raw) => PublicKey::from_raw(algorithm, &raw)?,
                None => refuse("S5", Reason::JwksInvalidKey, || {
                    PublicKey::placeholder(algorithm)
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
        self.keys.get(kid).cloned()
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

/// Rule S4. Returns the algorithm of a key that can check access tokens, or `None` to skip it.
fn key_algorithm(key: &Object) -> Option<Algorithm> {
    let absent_or = |name: &str, check: &dyn Fn(&Json) -> bool| key.get(name).is_none_or(check);
    let common = usable(absent_or("use", &|key_use| key_use.text() == Some("sig")))
        && usable(absent_or(
            "key_ops",
            &|ops| matches!(ops.list(), Some([only]) if only.text() == Some("verify")),
        ));
    if !common {
        return None;
    }
    match key.text("kty") {
        Some("OKP") => {
            let ok = usable(key.text("crv") == Some("Ed25519"))
                && usable(absent_or("alg", &|alg| {
                    alg.text().and_then(Algorithm::from_jws_alg) == Some(Algorithm::Ed25519)
                }));
            ok.then_some(Algorithm::Ed25519)
        }
        Some("AKP") => {
            let alg = key.text("alg").and_then(Algorithm::from_jws_alg);
            let ok = usable(matches!(alg, Some(Algorithm::MlDsa44 | Algorithm::MlDsa65)));
            ok.then(|| alg.unwrap_or(Algorithm::MlDsa44))
        }
        _ => usable(false).then_some(Algorithm::Ed25519),
    }
}

/// Whether the number without the sign bit is below 2^255 - 19.
fn is_below_field_prime(bytes: &[u8; 32]) -> bool {
    let [lowest, middle @ .., highest] = bytes;
    *lowest < 0xed || highest & 0x7f != 0x7f || middle.iter().any(|byte| *byte != 0xff)
}

/// Whether the encoded Ed25519 point (ignoring bit 255) is one of the 7 small-order encodings.
fn is_small_order(bytes: &[u8; 32]) -> bool {
    let mut cleared = *bytes;
    cleared[31] &= 0x7f;
    SMALL_ORDER.contains(&cleared)
}

/// Pure-Rust RFC 8032 section 5.1.3 check that `bytes` decodes to a point on Ed25519.
fn is_ed25519_curve_point(bytes: &[u8; 32]) -> bool {
    let sign = (bytes[31] >> 7) & 1;
    let y = Fe::from_bytes(bytes);
    let y2 = y.square();
    let u = y2.sub(Fe::ONE);
    let v = y2.mul(Fe::d()).add(Fe::ONE);
    let v3 = v.square().mul(v);
    let v7 = v3.square().mul(v);
    let mut x = u.mul(v3).mul(u.mul(v7).pow_p58());
    let check = v.mul(x.square());
    if check.to_bytes() != u.to_bytes() {
        if check.to_bytes() != Fe::ZERO.sub(u).to_bytes() {
            return false;
        }
        x = x.mul(Fe::sqrt_m1());
    }
    !(x.to_bytes() == [0u8; 32] && sign == 1)
}

/// Field element in GF(2^255 - 19) using five 51-bit little-endian limbs.
#[derive(Clone, Copy)]
struct Fe([u64; 5]);

impl Fe {
    const MASK: u64 = (1u64 << 51) - 1;
    const ZERO: Self = Self([0, 0, 0, 0, 0]);
    const ONE: Self = Self([1, 0, 0, 0, 0]);

    /// `d = -121665 / 121666 (mod 2^255 - 19)`.
    fn d() -> Self {
        const D_BYTES: [u8; 32] = [
            0xa3, 0x78, 0x59, 0x13, 0xca, 0x4d, 0xeb, 0x75, 0xab, 0xd8, 0x41, 0x41, 0x4d, 0x0a,
            0x70, 0x00, 0x98, 0xe8, 0x79, 0x77, 0x79, 0x40, 0xc7, 0x8c, 0x73, 0xfe, 0x6f, 0x2b,
            0xee, 0x6c, 0x03, 0x52,
        ];
        Self::from_bytes(&D_BYTES)
    }

    /// `2^((p - 1) / 4) mod (2^255 - 19)`, a square root of `-1`.
    fn sqrt_m1() -> Self {
        const SQRT_M1_BYTES: [u8; 32] = [
            0xb0, 0xa0, 0x0e, 0x4a, 0x27, 0x1b, 0xee, 0xc4, 0x78, 0xe4, 0x2f, 0xad, 0x06, 0x18,
            0x43, 0x2f, 0xa7, 0xd7, 0xfb, 0x3d, 0x99, 0x00, 0x4d, 0x2b, 0x0b, 0xdf, 0xc1, 0x4f,
            0x80, 0x24, 0x83, 0x2b,
        ];
        Self::from_bytes(&SQRT_M1_BYTES)
    }

    fn from_bytes(bytes: &[u8; 32]) -> Self {
        let load8 = |offset: usize| {
            u64::from_le_bytes([
                bytes[offset],
                bytes[offset + 1],
                bytes[offset + 2],
                bytes[offset + 3],
                bytes[offset + 4],
                bytes[offset + 5],
                bytes[offset + 6],
                bytes[offset + 7],
            ])
        };
        Self([
            load8(0) & Self::MASK,
            (load8(6) >> 3) & Self::MASK,
            (load8(12) >> 6) & Self::MASK,
            (load8(19) >> 1) & Self::MASK,
            (load8(24) >> 12) & Self::MASK,
        ])
    }

    fn reduce(mut limbs: [u128; 5]) -> Self {
        for _ in 0..2 {
            for i in 0..5 {
                let carry = limbs[i] >> 51;
                limbs[i] &= u128::from(Self::MASK);
                if i == 4 {
                    limbs[0] += carry * 19;
                } else {
                    limbs[i + 1] += carry;
                }
            }
        }
        Self([
            limbs[0] as u64,
            limbs[1] as u64,
            limbs[2] as u64,
            limbs[3] as u64,
            limbs[4] as u64,
        ])
    }

    fn add(self, other: Self) -> Self {
        Self::reduce([
            u128::from(self.0[0]) + u128::from(other.0[0]),
            u128::from(self.0[1]) + u128::from(other.0[1]),
            u128::from(self.0[2]) + u128::from(other.0[2]),
            u128::from(self.0[3]) + u128::from(other.0[3]),
            u128::from(self.0[4]) + u128::from(other.0[4]),
        ])
    }

    fn sub(self, other: Self) -> Self {
        const TWO_P0: u128 = 2 * ((1u128 << 51) - 19);
        const TWO_PN: u128 = 2 * ((1u128 << 51) - 1);
        Self::reduce([
            u128::from(self.0[0]) + TWO_P0 - u128::from(other.0[0]),
            u128::from(self.0[1]) + TWO_PN - u128::from(other.0[1]),
            u128::from(self.0[2]) + TWO_PN - u128::from(other.0[2]),
            u128::from(self.0[3]) + TWO_PN - u128::from(other.0[3]),
            u128::from(self.0[4]) + TWO_PN - u128::from(other.0[4]),
        ])
    }

    fn mul(self, other: Self) -> Self {
        let a = self.0.map(u128::from);
        let b = other.0.map(u128::from);
        let mut out = [0u128; 5];
        for i in 0..5 {
            for j in 0..5 {
                let prod = a[i] * b[j];
                if i + j < 5 {
                    out[i + j] += prod;
                } else {
                    out[i + j - 5] += prod * 19;
                }
            }
        }
        Self::reduce(out)
    }

    fn square(self) -> Self {
        self.mul(self)
    }

    /// Raises `self` to `(p - 5) / 8 = 2^252 - 3`.
    fn pow_p58(self) -> Self {
        let mut acc = self;
        for _ in 0..249 {
            acc = acc.square().mul(self);
        }
        acc = acc.square();
        acc.square().mul(self)
    }

    fn to_bytes(self) -> [u8; 32] {
        let mut h = Self::reduce(self.0.map(u128::from)).0;
        let mut q = (h[0] + 19) >> 51;
        q = (h[1] + q) >> 51;
        q = (h[2] + q) >> 51;
        q = (h[3] + q) >> 51;
        q = (h[4] + q) >> 51;

        h[0] += 19 * q;
        let c = h[0] >> 51;
        h[0] &= Self::MASK;
        h[1] += c;
        let c = h[1] >> 51;
        h[1] &= Self::MASK;
        h[2] += c;
        let c = h[2] >> 51;
        h[2] &= Self::MASK;
        h[3] += c;
        let c = h[3] >> 51;
        h[3] &= Self::MASK;
        h[4] += c;
        h[4] &= Self::MASK;

        let w0 = h[0] | (h[1] << 51);
        let w1 = (h[1] >> 13) | (h[2] << 38);
        let w2 = (h[2] >> 26) | (h[3] << 25);
        let w3 = (h[3] >> 39) | (h[4] << 12);

        let mut out = [0u8; 32];
        out[0..8].copy_from_slice(&w0.to_le_bytes());
        out[8..16].copy_from_slice(&w1.to_le_bytes());
        out[16..24].copy_from_slice(&w2.to_le_bytes());
        out[24..32].copy_from_slice(&w3.to_le_bytes());
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn field_constants_satisfy_ed25519_identities() {
        let a = Fe([121_666, 0, 0, 0, 0]);
        let b = Fe([121_665, 0, 0, 0, 0]);
        assert_eq!(Fe::d().mul(a).add(b).to_bytes(), [0u8; 32]);
        assert_eq!(Fe::sqrt_m1().square().add(Fe::ONE).to_bytes(), [0u8; 32]);
    }

    #[test]
    fn curve_point_check_matches_known_points() {
        let mut not_a_point = [0u8; 32];
        not_a_point[0] = 2;
        assert!(!is_ed25519_curve_point(&not_a_point));

        let mut canonical_three = [0u8; 32];
        canonical_three[0] = 3;
        assert!(is_ed25519_curve_point(&canonical_three));

        // Neutral point (0, 1) with sign bit 0 is valid on the curve; with sign bit 1 it is not.
        let mut neutral = [0u8; 32];
        neutral[0] = 1;
        assert!(is_ed25519_curve_point(&neutral));
        neutral[31] = 0x80;
        assert!(!is_ed25519_curve_point(&neutral));
    }
}
