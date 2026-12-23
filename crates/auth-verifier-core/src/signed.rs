//! The lower layer: text form, header, signature and strict JSON of any token signed the
//! way the contract describes. Rules T1 to T3, H1 to H4, K1, K2 and J1 to J6.

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;

use crate::json::{Object, parse_compact};
use crate::keys::{Algorithm, PublicKey};
use crate::reason::{Reason, Refused};
use crate::refuse::{refuse, require};

/// The longest accepted token. An issuer must refuse to sign a longer one.
pub const MAX_TOKEN_BYTES: usize = 8192;

/// A token with a good signature. Its fields are not checked yet, not even the expiry time.
#[derive(Debug)]
pub struct SignedToken {
    kid: String,
    payload: Vec<u8>,
    pub(crate) fields: Object,
}

impl SignedToken {
    /// Id of the key that signed the token.
    pub fn kid(&self) -> &str {
        &self.kid
    }

    /// The payload: one compact JSON object without repeated names.
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
}

/// Checks the signature and the form of a token of the given `typ`, and nothing else.
///
/// Use it for your own kinds of tokens, and then check **every** field yourself: who issued
/// the token, for whom, and until when. For access tokens use
/// [`verify_access_token`](crate::verify_access_token), which does all of that.
///
/// `key` finds a public key by its id. It is called at most once per token.
pub fn verify_signed(
    token: &[u8],
    typ: &str,
    key: impl FnOnce(&str) -> Option<PublicKey>,
) -> Result<SignedToken, Refused> {
    require(
        (1..=MAX_TOKEN_BYTES).contains(&token.len()),
        "T1",
        Reason::TokenSize,
    )?;

    let mut parts = token.split(|byte| *byte == b'.');
    let [header, payload, signature] = [(); 3].map(|()| parts.next().unwrap_or_default());
    let complete = ![header, payload, signature].contains(&b"".as_slice());
    require(
        complete && parts.next().is_none(),
        "T2",
        Reason::TokenFormat,
    )?;
    let signed = &token[..(header.len() + 1 + payload.len()).min(token.len())];

    let decoded = (|| Some([decode(header)?, decode(payload)?, decode(signature)?]))();
    let [header, payload, signature] = match decoded {
        Some(decoded) => decoded,
        None => refuse("T3", Reason::TokenEncoding, <[Vec<u8>; 3]>::default)?,
    };

    let header = parse_compact(&header, Reason::HeaderJson)?;
    let [actual_typ, alg, kid] = ["typ", "alg", "kid"].map(|name| header.text(name));
    let complete = actual_typ.is_some() && alg.is_some() && kid.is_some();
    require(complete && header.len() == 3, "H1", Reason::HeaderFields)?;
    require(actual_typ == Some(typ), "H2", Reason::HeaderTyp)?;
    let alg = alg.and_then(Algorithm::from_jws_alg);
    require(alg.is_some(), "H3", Reason::HeaderAlg)?;
    let alg = alg.unwrap_or(Algorithm::Ed25519);
    let kid = kid.unwrap_or_default();
    require(is_kid(kid), "H4", Reason::HeaderKid)?;

    let key = key(kid);
    require(key.is_some(), "K1", Reason::KeyUnknown)?;
    let matches_alg = key.as_ref().is_some_and(|key| key.algorithm() == alg);
    require(matches_alg, "K2", Reason::Signature)?;
    let genuine = key.as_ref().is_some_and(|key| key.verify(signed, &signature));
    require(genuine, "K2", Reason::Signature)?;

    let fields = parse_compact(&payload, Reason::PayloadJson)?;
    Ok(SignedToken {
        kid: kid.to_owned(),
        payload,
        fields,
    })
}

pub(crate) fn is_kid(kid: &str) -> bool {
    (1..=64).contains(&kid.len())
        && kid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// Decodes base64url without padding. The decoder refuses other characters and unused bits
/// that are set, so every value has exactly one accepted text.
pub(crate) fn decode(text: &[u8]) -> Option<Vec<u8>> {
    URL_SAFE_NO_PAD.decode(text).ok()
}
