//! Key sets: the one for the test tokens, and others to test how a key set is read.

use aws_lc_rs::encoding::AsDer as _;
use aws_lc_rs::signature::{KeyPair as _, ML_DSA_44, ML_DSA_65, ParsedPublicKey, PqdsaKeyPair};
use serde::Serialize;
use serde_json::{Value, json};

use crate::mint::{Keys, b64, loosen};

/// Encodings of the points of small order, with the sign bit cleared.
pub const SMALL_ORDER: [&str; 7] = [
    "0000000000000000000000000000000000000000000000000000000000000000",
    "0100000000000000000000000000000000000000000000000000000000000000",
    "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
    "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
    "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    "eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
];

#[derive(Serialize)]
pub struct Case {
    pub name: String,
    pub rule: &'static str,
    pub why: &'static str,
    pub accept: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<&'static str>,
    /// Ids of the keys that remain.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub kids: Option<Vec<String>>,
    /// The key set as text, because some of them are not valid JSON.
    pub jwks: String,
}

fn jwk(kid: &str, x: impl AsRef<[u8]>) -> Value {
    json!({"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "key_ops": ["verify"], "kid": kid, "x": b64(x)})
}

fn akp_jwk(kid: &str, alg: &str, public: impl AsRef<[u8]>) -> Value {
    json!({"kty": "AKP", "alg": alg, "use": "sig", "key_ops": ["verify"], "kid": kid, "pub": b64(public)})
}

/// The keys a verifier of the test tokens is given.
pub fn access_keys(keys: &Keys) -> Value {
    json!({"keys": [
        jwk("access-1", keys.access_1.verifying_key()),
        jwk("access-2", keys.access_2.verifying_key()),
        akp_jwk("mldsa44-1", "ML-DSA-44", keys.mldsa44_1.public_key()),
        akp_jwk("mldsa65-1", "ML-DSA-65", keys.mldsa65_1.public_key()),
    ]})
}

/// Everything needed to sign more tokens. These keys are public on purpose.
pub fn test_keys(keys: &Keys) -> Value {
    let ed_entry = |kid: &str, key: &ed25519_dalek::SigningKey, about: &str| {
        json!({"kid": kid, "alg": "EdDSA", "about": about, "seed": b64(key.to_bytes()), "x": b64(key.verifying_key())})
    };
    let pq_entry = |kid: &str, alg: &str, key: &PqdsaKeyPair, about: &str| {
        let seed = key.seed().expect("pqdsa key from seed");
        json!({"kid": kid, "alg": alg, "about": about, "seed": b64(seed.as_ref()), "pub": b64(key.public_key())})
    };
    json!({
        "warning": "These private keys are public test data. Never use them for anything else.",
        "keys": [
            ed_entry("access-1", &keys.access_1, "Signs Ed25519 access tokens. In jwks.json."),
            ed_entry("access-2", &keys.access_2, "The next Ed25519 key for access tokens. In jwks.json."),
            pq_entry("mldsa44-1", "ML-DSA-44", &keys.mldsa44_1, "Signs ML-DSA-44 access tokens. In jwks.json."),
            pq_entry("mldsa65-1", "ML-DSA-65", &keys.mldsa65_1, "Signs ML-DSA-65 access tokens. In jwks.json."),
            ed_entry("id-1", &keys.id, "Signs ID tokens. Not in jwks.json: a verifier of access tokens must not get it."),
            ed_entry("nope", &keys.stranger, "Belongs to a stranger. Not in jwks.json."),
            pq_entry("mldsa44-nope", "ML-DSA-44", &keys.mldsa44_stranger, "Belongs to a stranger. Not in jwks.json."),
            pq_entry("mldsa65-nope", "ML-DSA-65", &keys.mldsa65_stranger, "Belongs to a stranger. Not in jwks.json."),
        ]
    })
}

pub fn unhex(text: &str) -> [u8; 32] {
    std::array::from_fn(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).expect("hex"))
}

#[allow(clippy::too_many_lines)]
pub fn cases(keys: &Keys) -> Vec<Case> {
    let point = keys.access_1.verifying_key();
    let ml44_pub = keys.mldsa44_1.public_key().as_ref();
    let ml65_pub = keys.mldsa65_1.public_key().as_ref();
    let good = || jwk("k1", point);
    let good_ml44 = || akp_jwk("m44", "ML-DSA-44", ml44_pub);
    let good_ml65 = || akp_jwk("m65", "ML-DSA-65", ml65_pub);
    let set = |entries: &[Value]| json!({"keys": entries}).to_string();
    let with = |name: &str, value: Value| {
        let mut key = good();
        key[name] = value;
        key
    };
    let with_akp = |mut key: Value, name: &str, value: Value| {
        key[name] = value;
        key
    };
    let without = |names: &[&str]| {
        let mut key = good();
        for name in names {
            key.as_object_mut().expect("an object").remove(*name);
        }
        key
    };
    let without_akp = |mut key: Value, names: &[&str]| {
        for name in names {
            key.as_object_mut().expect("an object").remove(*name);
        }
        key
    };
    let numbered = |count: usize| {
        let entries: Vec<Value> = (0..count).map(|n| jwk(&format!("k{n}"), point)).collect();
        set(&entries)
    };
    let mut out = Vec::new();

    let mut accept = |name: &str, rule, kids: &[&str], jwks: String, why| {
        out.push(Case {
            name: name.to_owned(),
            rule,
            why,
            accept: true,
            reason: None,
            kids: Some(kids.iter().map(|kid| (*kid).to_owned()).collect()),
            jwks,
        });
    };
    accept("one_key", "S7", &["k1"], set(&[good()]), "The usual form.");
    accept(
        "only_required_fields",
        "S4",
        &["k1"],
        set(&[without(&["alg", "use", "key_ops"])]),
        "alg, use and key_ops may be absent for OKP.",
    );
    accept(
        "alg_ed25519",
        "S4",
        &["k1"],
        set(&[with("alg", json!("Ed25519"))]),
        "The new name from RFC 9864.",
    );
    accept(
        "akp_mldsa44",
        "S4",
        &["m44"],
        set(&[good_ml44()]),
        "An ML-DSA-44 public key (RFC 9964).",
    );
    accept(
        "akp_mldsa65",
        "S4",
        &["m65"],
        set(&[good_ml65()]),
        "An ML-DSA-65 public key (RFC 9964).",
    );
    accept(
        "akp_only_required_fields",
        "S4",
        &["m44"],
        set(&[without_akp(good_ml44(), &["use", "key_ops"])]),
        "use and key_ops may be absent for AKP, while alg is required.",
    );
    accept(
        "mixed_ed25519_and_mldsa",
        "S4",
        &["k1", "m44", "m65"],
        set(&[good(), good_ml44(), good_ml65()]),
        "Ed25519, ML-DSA-44 and ML-DSA-65 keys may live side by side in one key set.",
    );
    accept(
        "unknown_field",
        "S4",
        &["k1"],
        set(&[with("note", json!("x"))]),
        "Unknown fields of a key are ignored.",
    );
    accept(
        "spaces_and_line_breaks",
        "S1",
        &["k1"],
        serde_json::to_string_pretty(&json!({"keys": [good()]})).expect("serializable"),
        "A key set does not have to be compact.",
    );
    let longest = "k".repeat(64);
    accept(
        "longest_kid",
        "S5",
        &[&longest],
        set(&[jwk(&longest, point)]),
        "A kid of 64 characters.",
    );
    let names: Vec<String> = (0..64).map(|n| format!("k{n}")).collect();
    let names: Vec<&str> = names.iter().map(String::as_str).collect();
    accept("most_keys", "S2", &names, numbered(64), "64 keys.");
    accept(
        "generation",
        "S2",
        &["k1"],
        json!({"generation": 3, "keys": [good()]}).to_string(),
        "The number of this edition of the set.",
    );
    accept(
        "canonical_height",
        "S5",
        &["k1"],
        set(&[jwk("k1", unhex(&format!("03{}", "00".repeat(31))))]),
        "The point of x_not_reduced_3, written in the canonical way.",
    );
    accept(
        "fraction_elsewhere",
        "S1",
        &["k1"],
        set(&[good()]).replacen('{', "{\"note\":[1.5,1e3,-0],", 1),
        "Finite IEEE-754 numbers in unknown fields are ignored.",
    );
    accept(
        "names_that_are_special_in_javascript",
        "S1",
        &["k1"],
        set(&[good()]).replacen('{', "{\"2\":0,\"1\":0,\"__proto__\":{\"keys\":[]},", 1),
        "Names are only data.",
    );
    let rsa = json!({"kty": "RSA", "kid": "r1", "n": "AQAB", "e": "AQAB"});
    let p256 = json!({"kty": "EC", "crv": "P-256", "kid": "k1", "x": "AA", "y": "AA"});
    accept(
        "keys_of_other_types_are_skipped",
        "S4",
        &["k1"],
        set(&[
            rsa,
            p256,
            good(),
            json!({"kty": "NEW", "kid": "n1"}),
            with("crv", json!("Ed448")),
            with("alg", json!("Ed448")),
            with("alg", json!("ML-DSA-44")),
            with("use", json!("enc")),
            with("key_ops", json!(["sign"])),
            with("key_ops", json!(["sign", "verify"])),
            with_akp(good_ml44(), "alg", json!("ML-DSA-87")),
            without_akp(good_ml44(), &["alg"]),
            with_akp(good_ml44(), "alg", json!("EdDSA")),
        ]),
        "A new type of key must not break verifiers that do not know it. Skipped keys may even share a kid with a good one.",
    );

    let mut refuse = |name: &str, rule, reason, jwks: String, why| {
        out.push(Case {
            name: name.to_owned(),
            rule,
            why,
            accept: false,
            reason: Some(reason),
            kids: None,
            jwks,
        });
    };
    let one = set(&[good()]);
    refuse(
        "not_json",
        "S1",
        "jwks_json",
        "<html>".to_owned(),
        "An error page instead of a key set.",
    );
    refuse(
        "cut_off",
        "S1",
        "jwks_json",
        one[..one.len() - 1].to_owned(),
        "The download was cut off.",
    );
    refuse(
        "is_list",
        "S1",
        "jwks_json",
        format!("[{one}]"),
        "The set must be an object.",
    );
    refuse(
        "same_name_twice",
        "S1",
        "jwks_json",
        one.replace(r#""kid":"k1""#, r#""kid":"k0","kid":"k1""#),
        "Parsers disagree on which kid counts.",
    );
    refuse(
        "too_deep",
        "S1",
        "jwks_json",
        json!({"keys": [good()], "x": [[[[[[[[0]]]]]]]]}).to_string(),
        "Nine levels.",
    );
    refuse(
        "too_large",
        "S1",
        "jwks_json",
        format!("{one}{}", " ".repeat(262_145 - one.len())),
        "262145 bytes. The end is only spaces.",
    );
    for (name, number, why) in [
        (
            "number_overflow",
            "1e400",
            "Overflows IEEE-754 double: parsers disagree unless every verifier refuses it.",
        ),
        (
            "number_negative_overflow",
            "-1e400",
            "Negative overflow is refused too.",
        ),
        (
            "number_infinity",
            "Infinity",
            "Infinity is not JSON, but some libraries read it.",
        ),
        (
            "number_negative_infinity",
            "-Infinity",
            "-Infinity is not JSON, but some libraries read it.",
        ),
        (
            "not_a_number",
            "NaN",
            "NaN is not JSON, but some libraries read it.",
        ),
    ] {
        refuse(
            name,
            "S1",
            "jwks_json",
            set(&[good()]).replacen('{', &format!("{{\"note\":{number},"), 1),
            why,
        );
    }
    refuse(
        "without_keys",
        "S2",
        "jwks_structure",
        "{}".to_owned(),
        "keys is required.",
    );
    refuse(
        "keys_is_object",
        "S2",
        "jwks_structure",
        json!({"keys": {"k1": good()}}).to_string(),
        "keys must be a list.",
    );
    refuse(
        "no_keys",
        "S2",
        "jwks_structure",
        set(&[]),
        "At least one key.",
    );
    refuse(
        "too_many_keys",
        "S2",
        "jwks_structure",
        numbered(65),
        "65 keys.",
    );
    refuse(
        "key_is_string",
        "S2",
        "jwks_structure",
        set(&[good(), json!("k2")]),
        "Every key must be an object.",
    );
    for (name, value) in [
        ("generation_is_text", json!("3")),
        ("generation_is_negative", json!(-1)),
        ("generation_is_null", Value::Null),
    ] {
        let jwks = json!({"generation": value, "keys": [good()]}).to_string();
        refuse(
            name,
            "S2",
            "jwks_structure",
            jwks,
            "generation must be an integer that is not negative.",
        );
    }
    for (name, number) in [
        ("generation_with_fraction", "1.0"),
        ("generation_with_exponent", "1e0"),
        ("generation_is_negative_zero", "-0"),
        ("generation_too_large", "9007199254740992"),
    ] {
        let jwks = set(&[good()]).replacen('{', &format!("{{\"generation\":{number},"), 1);
        refuse(
            name,
            "S2",
            "jwks_structure",
            jwks,
            "generation is written as in rule J6.",
        );
    }
    for part in ["d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"] {
        refuse(
            &format!("private_part_{part}"),
            "S3",
            "jwks_private_key",
            set(&[good(), json!({"kty": "NEW", "kid": "n1", part: "AA"})]),
            "A secret was published. This counts for skipped keys too.",
        );
    }
    for (name, kid, why) in [
        ("kid_empty", json!(""), "At least one character."),
        ("kid_too_long", json!("k".repeat(65)), "65 characters."),
        ("kid_with_space", json!("k 1"), "A space is not allowed."),
        ("kid_is_number", json!(1), "kid must be a string."),
    ] {
        refuse(
            name,
            "S5",
            "jwks_invalid_key",
            set(&[with("kid", kid)]),
            why,
        );
    }
    refuse(
        "without_kid",
        "S5",
        "jwks_invalid_key",
        set(&[without(&["kid"])]),
        "kid is required.",
    );
    refuse(
        "without_x",
        "S5",
        "jwks_invalid_key",
        set(&[without(&["x"])]),
        "x is required.",
    );
    let x = b64(point);
    let mut not_a_point = [0u8; 32];
    not_a_point[0] = 2;
    for (name, x, why) in [
        ("x_with_padding", format!("{x}="), "Padding is not used."),
        (
            "x_with_loose_bits",
            loosen(&x),
            "Unused bits of the last character are set.",
        ),
        ("x_too_short", b64(&point.as_bytes()[..31]), "31 bytes."),
        (
            "x_too_long",
            b64([point.as_bytes().as_slice(), &[0]].concat()),
            "33 bytes.",
        ),
        (
            "x_is_not_a_point",
            b64(not_a_point),
            "No point of the curve has this encoding.",
        ),
    ] {
        refuse(
            name,
            "S5",
            "jwks_invalid_key",
            set(&[with("x", json!(x))]),
            why,
        );
    }
    for (n, hex) in SMALL_ORDER.iter().enumerate() {
        let mut bytes = unhex(hex);
        for sign in ["", "_with_sign_bit"] {
            refuse(
                &format!("small_order_{}{sign}", n + 1),
                "S5",
                "jwks_invalid_key",
                set(&[jwk("weak-1", bytes)]),
                "A point of small order. Anybody can produce a signature for it.",
            );
            bytes[31] |= 0x80;
        }
    }
    // 2^255 - 19 + n is another way to write n. Only those that are points at all.
    for n in 2..19u8 {
        let mut bytes = unhex(SMALL_ORDER[5]);
        bytes[0] += n;
        if ed25519_dalek::VerifyingKey::from_bytes(&bytes).is_ok_and(|key| !key.is_weak()) {
            refuse(
                &format!("x_not_reduced_{n}"),
                "S5",
                "jwks_invalid_key",
                set(&[jwk("k1", bytes)]),
                "The number is not below 2^255 - 19. Some libraries reduce it silently.",
            );
        }
    }
    // ML-DSA-44 and ML-DSA-65 key validation (rule S5).
    let ml44_b64 = b64(ml44_pub);
    let mut ml44_zero_tail = ml44_pub.to_vec();
    *ml44_zero_tail.last_mut().expect("non-empty") = 0;
    let ml44_spki = ParsedPublicKey::new(&ML_DSA_44, ml44_pub)
        .expect("parse ml44")
        .as_der()
        .expect("ml44 spki der");
    let ml65_spki = ParsedPublicKey::new(&ML_DSA_65, ml65_pub)
        .expect("parse ml65")
        .as_der()
        .expect("ml65 spki der");
    refuse(
        "mldsa44_without_pub",
        "S5",
        "jwks_invalid_key",
        set(&[without_akp(good_ml44(), &["pub"])]),
        "pub is required for AKP.",
    );
    refuse(
        "mldsa65_without_pub",
        "S5",
        "jwks_invalid_key",
        set(&[without_akp(good_ml65(), &["pub"])]),
        "pub is required for AKP.",
    );
    for (name, pub_val, why) in [
        (
            "mldsa44_pub_with_padding",
            format!("{ml44_b64}=="),
            "Padding is not used.",
        ),
        (
            "mldsa44_pub_with_loose_bits",
            loosen(&b64(&ml44_zero_tail)),
            "Unused bits of the last character are set.",
        ),
        (
            "mldsa44_pub_too_short",
            b64(&ml44_pub[..ml44_pub.len() - 1]),
            "1311 bytes instead of 1312.",
        ),
        (
            "mldsa44_pub_too_long",
            b64([ml44_pub, &[0]].concat()),
            "1313 bytes instead of 1312.",
        ),
        (
            "mldsa44_pub_is_spki_der",
            b64(ml44_spki.as_ref()),
            "RFC 9964 requires raw public key bytes, not DER-encoded SubjectPublicKeyInfo.",
        ),
    ] {
        refuse(
            name,
            "S5",
            "jwks_invalid_key",
            set(&[with_akp(good_ml44(), "pub", json!(pub_val))]),
            why,
        );
    }
    for (name, pub_val, why) in [
        (
            "mldsa65_pub_too_short",
            b64(&ml65_pub[..ml65_pub.len() - 1]),
            "1951 bytes instead of 1952.",
        ),
        (
            "mldsa65_pub_too_long",
            b64([ml65_pub, &[0]].concat()),
            "1953 bytes instead of 1952.",
        ),
        (
            "mldsa65_pub_is_spki_der",
            b64(ml65_spki.as_ref()),
            "RFC 9964 requires raw public key bytes, not DER-encoded SubjectPublicKeyInfo.",
        ),
    ] {
        refuse(
            name,
            "S5",
            "jwks_invalid_key",
            set(&[with_akp(good_ml65(), "pub", json!(pub_val))]),
            why,
        );
    }
    refuse(
        "one_bad_key_of_two",
        "S5",
        "jwks_invalid_key",
        set(&[good(), jwk("k2", not_a_point)]),
        "The whole set is refused, not only the bad key.",
    );
    refuse(
        "order_private_part_before_invalid_key",
        "S3",
        "jwks_private_key",
        set(&[
            jwk("k1", not_a_point),
            json!({"kty": "NEW", "kid": "n1", "d": "AA"}),
        ]),
        "The first key breaks S5, the second S3. Rules go before keys.",
    );
    refuse(
        "order_invalid_key_before_same_kid",
        "S5",
        "jwks_invalid_key",
        set(&[good(), good(), jwk("k2", not_a_point)]),
        "The second key breaks S6, the third S5. Rules go before keys.",
    );
    refuse(
        "same_kid_twice",
        "S6",
        "jwks_duplicate_kid",
        set(&[good(), jwk("k1", keys.access_2.verifying_key())]),
        "It is not clear which key to use.",
    );
    refuse(
        "same_key_twice",
        "S6",
        "jwks_duplicate_kid",
        set(&[good(), good()]),
        "Even when both keys are equal.",
    );
    refuse(
        "same_kid_ed25519_and_mldsa",
        "S6",
        "jwks_duplicate_kid",
        set(&[good(), akp_jwk("k1", "ML-DSA-44", ml44_pub)]),
        "An OKP key and an AKP key must not share a kid.",
    );
    for (name, field, value) in [
        ("only_ed448", "crv", "Ed448"),
        ("only_rsa", "kty", "RSA"),
        ("only_for_encryption", "use", "enc"),
        ("only_other_alg", "alg", "RS256"),
        ("only_okp_with_mldsa44_alg", "alg", "ML-DSA-44"),
    ] {
        refuse(
            name,
            "S7",
            "jwks_no_key",
            set(&[with(field, json!(value))]),
            "Every key was skipped.",
        );
    }
    for (name, entry, why) in [
        (
            "only_akp_ml_dsa_87",
            with_akp(good_ml44(), "alg", json!("ML-DSA-87")),
            "ML-DSA-87 is not in this contract, so the key is skipped.",
        ),
        (
            "only_akp_without_alg",
            without_akp(good_ml44(), &["alg"]),
            "RFC 9964 requires alg on every AKP key.",
        ),
        (
            "only_akp_with_eddsa",
            with_akp(good_ml44(), "alg", json!("EdDSA")),
            "EdDSA belongs on OKP, not AKP.",
        ),
        (
            "only_akp_for_encryption",
            with_akp(good_ml44(), "use", json!("enc")),
            "Only sig keys are used for tokens.",
        ),
        (
            "only_akp_with_sign_key_ops",
            with_akp(good_ml44(), "key_ops", json!(["sign"])),
            "Only verify keys are used for tokens.",
        ),
    ] {
        refuse(name, "S7", "jwks_no_key", set(&[entry]), why);
    }
    for (name, field, value) in [
        ("two_key_operations", "key_ops", json!(["verify", "sign"])),
        ("verify_twice", "key_ops", json!(["verify", "verify"])),
        ("key_operations_are_null", "key_ops", Value::Null),
        ("alg_is_null", "alg", Value::Null),
        ("use_is_null", "use", Value::Null),
    ] {
        refuse(
            name,
            "S7",
            "jwks_no_key",
            set(&[with(field, value)]),
            "key_ops is exactly one verify, and null never means absent.",
        );
    }
    refuse(
        "only_without_kty",
        "S7",
        "jwks_no_key",
        set(&[without(&["kty"])]),
        "A key without a type is skipped.",
    );
    out
}

/// Whether a new key set may take the place of the current one, rule S8.
#[derive(Serialize)]
pub struct Replacement {
    pub name: &'static str,
    pub rule: &'static str,
    pub why: &'static str,
    pub accept: bool,
    pub current: String,
    pub next: String,
}

pub fn replacements(keys: &Keys) -> Vec<Replacement> {
    let set = |generation: Option<u32>, key: &ed25519_dalek::SigningKey| {
        let mut set = json!({"keys": [jwk("k1", key.verifying_key())]});
        if let Some(generation) = generation {
            set["generation"] = generation.into();
        }
        set.to_string()
    };
    let (old, new) = (&keys.access_1, &keys.access_2);
    let case = |name, accept, current, next, why| Replacement {
        name,
        rule: "S8",
        why,
        accept,
        current,
        next,
    };
    vec![
        case(
            "higher",
            true,
            set(Some(2), old),
            set(Some(3), new),
            "The usual change.",
        ),
        case(
            "same_set",
            true,
            set(Some(2), old),
            set(Some(2), old),
            "Nothing changed.",
        ),
        case(
            "never_counted",
            true,
            set(None, old),
            set(None, new),
            "The issuer does not count its sets.",
        ),
        case(
            "starts_to_count",
            true,
            set(None, old),
            set(Some(0), new),
            "The issuer starts to count.",
        ),
        case(
            "lower",
            false,
            set(Some(2), old),
            set(Some(1), new),
            "An old copy, for example from a cache.",
        ),
        case(
            "same_number_other_keys",
            false,
            set(Some(2), old),
            set(Some(2), new),
            "One of the two sets is wrong.",
        ),
        case(
            "number_is_gone",
            false,
            set(Some(2), old),
            set(None, new),
            "It is not clear which set is newer.",
        ),
    ]
}
