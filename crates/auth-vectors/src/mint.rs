//! Keys, field lists and signing. Fields are kept as raw JSON text, because many test
//! tokens need JSON that a serializer would never write.

use aws_lc_rs::signature::{ML_DSA_44_SIGNING, ML_DSA_65_SIGNING, PqdsaKeyPair};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use curve25519_dalek::Scalar;
use ed25519_dalek::{Signer as _, SigningKey};
use sha2::{Digest as _, Sha256, Sha512};

pub const NOW: i64 = 1_800_000_000;
pub const ISSUER: &str = "https://issuer.example.test";
pub const AUDIENCE: &str = "https://api.example.test";
pub const TENANT: &str = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01";
pub const OTHER_TENANT: &str = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b02";
pub const PLACE: &str = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01";
pub const OTHER_PLACE: &str = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c02";
pub const PERSON: &str = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01";
pub const JTI: &str = "01a29c49-73a1-711e-b277-d8afbb4b2522";

/// Canonical 43-character base64url SHA-256 thumbprint for `DPoP` `cnf.jkt` tests.
pub const CNF_JKT: &str = "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I";

/// Order of the Ed25519 group, little endian.
const GROUP_ORDER: [u8; 32] = [
    0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
];

/// The test keys. Every seed is one repeated byte, so nobody mistakes them for real keys.
pub struct Keys {
    pub access_1: SigningKey,
    pub access_2: SigningKey,
    pub id: SigningKey,
    pub stranger: SigningKey,
    pub mldsa44_1: PqdsaKeyPair,
    pub mldsa65_1: PqdsaKeyPair,
    pub mldsa44_stranger: PqdsaKeyPair,
    pub mldsa65_stranger: PqdsaKeyPair,
}

impl Keys {
    pub fn new() -> Self {
        let ed = |byte| SigningKey::from_bytes(&[byte; 32]);
        let ml44 = |byte| PqdsaKeyPair::from_seed(&ML_DSA_44_SIGNING, &[byte; 32]).expect("seed");
        let ml65 = |byte| PqdsaKeyPair::from_seed(&ML_DSA_65_SIGNING, &[byte; 32]).expect("seed");
        Self {
            access_1: ed(1),
            access_2: ed(3),
            id: ed(2),
            stranger: ed(9),
            mldsa44_1: ml44(4),
            mldsa65_1: ml65(5),
            mldsa44_stranger: ml44(10),
            mldsa65_stranger: ml65(11),
        }
    }
}

pub fn b64(bytes: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

pub fn unb64(text: &str) -> Vec<u8> {
    URL_SAFE_NO_PAD.decode(text).expect("canonical base64url")
}

/// JSON text of a string.
pub fn quote(text: &str) -> String {
    serde_json::to_string(text).expect("a string is always valid JSON")
}

/// An ordered JSON object whose values are raw JSON text.
#[derive(Clone)]
pub struct Fields(Vec<(&'static str, String)>);

impl Fields {
    pub fn header(kid: &str) -> Self {
        Self(vec![
            ("alg", quote("EdDSA")),
            ("typ", quote("at+jwt")),
            ("kid", quote(kid)),
        ])
    }

    pub fn header_with_alg(alg: &str, kid: &str) -> Self {
        Self(vec![
            ("alg", quote(alg)),
            ("typ", quote("at+jwt")),
            ("kid", quote(kid)),
        ])
    }

    fn principal(kind: &str, sub: &str, client_id: &str, now: i64) -> Self {
        Self(vec![
            ("iss", quote(ISSUER)),
            ("aud", quote(AUDIENCE)),
            ("sub", quote(sub)),
            ("client_id", quote(client_id)),
            ("jti", quote(JTI)),
            ("token_use", quote("access")),
            ("principal_kind", quote(kind)),
            ("tenant_id", quote(TENANT)),
            ("iat", (now - 10).to_string()),
            ("nbf", (now - 10).to_string()),
            ("exp", (now + 900).to_string()),
        ])
    }

    pub fn person(now: i64) -> Self {
        Self::principal("interactive", PERSON, "web", now)
            .text("place_id", PLACE)
            .text("sid", "session-1")
            .raw("membership_ver", "7")
            .raw("auth_time", (now - 1000).to_string())
            .raw("scopes", r#"["profile"]"#)
            .raw("amr", r#"["pwd","totp"]"#)
    }

    pub fn service(now: i64) -> Self {
        Self::principal("service", "service:worker", "worker", now)
            .raw("scopes", r#"["metrics:read"]"#)
    }

    /// Replaces a field in place or adds it at the end.
    pub fn raw(mut self, name: &'static str, json: impl Into<String>) -> Self {
        let json = json.into();
        match self.0.iter_mut().find(|(n, _)| *n == name) {
            Some((_, value)) => *value = json,
            None => self.0.push((name, json)),
        }
        self
    }

    pub fn text(self, name: &'static str, value: &str) -> Self {
        self.raw(name, quote(value))
    }

    pub fn without(mut self, name: &str) -> Self {
        let before = self.0.len();
        self.0.retain(|(n, _)| *n != name);
        assert_ne!(before, self.0.len(), "no field {name} to remove");
        self
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(n, _)| *n == name)
            .map(|(_, v)| v.as_str())
    }

    pub fn json(&self) -> String {
        let body: Vec<String> = self
            .0
            .iter()
            .map(|(n, v)| format!("{}:{v}", quote(n)))
            .collect();
        format!("{{{}}}", body.join(","))
    }

    /// The JSON with `extra` put before the closing brace.
    pub fn json_plus(&self, extra: impl AsRef<[u8]>) -> Vec<u8> {
        let mut out = self.json().into_bytes();
        out.pop();
        out.extend_from_slice(extra.as_ref());
        out.push(b'}');
        out
    }
}

/// Signs text that may not be valid base64url.
pub fn seal(signing_input: &str, key: &SigningKey) -> String {
    format!(
        "{signing_input}.{}",
        b64(key.sign(signing_input.as_bytes()).to_bytes())
    )
}

pub fn sign(header: impl AsRef<[u8]>, payload: impl AsRef<[u8]>, key: &SigningKey) -> String {
    seal(&format!("{}.{}", b64(header), b64(payload)), key)
}

pub fn seal_pqdsa(signing_input: &str, key: &PqdsaKeyPair) -> String {
    let mut sig = vec![0u8; key.algorithm().signature_len()];
    let len = key
        .sign(signing_input.as_bytes(), &mut sig)
        .expect("pqdsa sign");
    sig.truncate(len);
    format!("{signing_input}.{}", b64(&sig))
}

pub fn sign_pqdsa(
    header: impl AsRef<[u8]>,
    payload: impl AsRef<[u8]>,
    key: &PqdsaKeyPair,
) -> String {
    seal_pqdsa(&format!("{}.{}", b64(header), b64(payload)), key)
}

/// Changes only the unused low bits of the last character.
pub fn loosen(part: &str) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    assert_ne!(part.len() % 4, 0, "no unused bits in this part");
    let (head, last) = part.split_at(part.len() - 1);
    let index = ALPHABET
        .iter()
        .position(|c| *c == last.as_bytes()[0])
        .expect("base64url");
    assert_eq!(index % 4, 0, "unused bits must be zero");
    format!("{head}{}", char::from(ALPHABET[index + 1]))
}

/// The same signature with the group order added to its second half.
pub fn add_group_order(signature: &[u8]) -> Vec<u8> {
    let mut out = signature.to_vec();
    let mut carry = 0u16;
    for (byte, order) in out[32..].iter_mut().zip(GROUP_ORDER) {
        let sum = u16::from(*byte) + u16::from(order) + carry;
        *byte = (sum & 0xff) as u8;
        carry = sum >> 8;
    }
    assert_eq!(carry, 0);
    out
}

/// A signature with a chosen `R`. If `R` is the neutral point, the plain equation of RFC 8032
/// holds. For the other points of small order it holds after multiplying by 8, which RFC 8032
/// allows too.
pub fn sign_with_r(signing_input: &str, key: &SigningKey, r: &[u8; 32]) -> String {
    let hash = Sha512::new()
        .chain_update(r)
        .chain_update(key.verifying_key().as_bytes())
        .chain_update(signing_input)
        .finalize();
    let s = Scalar::from_bytes_mod_order_wide(&hash.into()) * key.to_scalar();
    format!(
        "{signing_input}.{}",
        b64([r.as_slice(), s.as_bytes()].concat())
    )
}

pub fn hmac_sha256(key: &[u8; 32], message: &[u8]) -> Vec<u8> {
    let pad = |byte: u8| {
        let mut block = [byte; 64];
        block.iter_mut().zip(key).for_each(|(b, k)| *b ^= k);
        block
    };
    let inner = Sha256::new()
        .chain_update(pad(0x36))
        .chain_update(message)
        .finalize();
    Sha256::new()
        .chain_update(pad(0x5c))
        .chain_update(inner)
        .finalize()
        .to_vec()
}
