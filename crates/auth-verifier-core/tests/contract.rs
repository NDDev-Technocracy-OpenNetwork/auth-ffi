//! The verifier against the test tokens, and against tokens that were damaged.

mod vectors;

use std::collections::BTreeMap;
use std::sync::RwLock;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use nddev_auth_verifier_core::{
    AccessPolicy, Algorithm, KeySet, PrincipalKind, PublicKey, Reason, Refused,
    verify_access_token, verify_signed,
};
use serde_json::{Value, json};
use vectors::Vectors;

vectors::define_check!();

fn person(vectors: &Vectors) -> String {
    let case = vectors
        .tokens
        .iter()
        .find(|case| case["name"] == "person")
        .expect("the case");
    case["token"].as_str().expect("text").to_owned()
}

fn default_policy(vectors: &Vectors) -> AccessPolicy {
    policy(&vectors.policies["default"])
}

/// `ROUNDS=100 cargo test garbage` tries a hundred times as many inputs, and new ones.
fn rounds(usual: u64) -> u64 {
    usual * more_rounds().unwrap_or(1)
}

fn more_rounds() -> Option<u64> {
    std::env::var("ROUNDS")
        .ok()
        .map(|text| text.parse().expect("ROUNDS is a number"))
}

/// The same numbers on every run.
struct Random(u64);

impl Random {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut x = self.0;
        x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        x ^ (x >> 31)
    }

    fn below(&mut self, limit: usize) -> usize {
        usize::try_from(self.next() % limit as u64).expect("small")
    }

    fn bytes(&mut self, longest: usize) -> Vec<u8> {
        (0..self.below(longest))
            .map(|_| self.next().to_le_bytes()[0])
            .collect()
    }

    /// Changes, removes, repeats or adds a few bytes.
    fn damage(&mut self, bytes: &mut Vec<u8>) {
        const LIKELY: &[u8] = b".{}[]\",:\\ue0-9AZ_ \n\0\xff";
        for _ in 0..=self.below(4) {
            let at = self.below(bytes.len() + 1);
            let likely = LIKELY[self.below(LIKELY.len())];
            match (self.below(4), at < bytes.len()) {
                (0, true) => bytes[at] = likely,
                (1, true) => bytes[at] ^= 1 << self.below(8),
                (2, true) => drop(bytes.drain(at..(at + 1 + self.below(8)).min(bytes.len()))),
                _ => bytes.insert(at, likely),
            }
        }
    }
}

#[test]
fn every_test_token_and_key_set_gives_the_expected_answer() {
    let vectors = Vectors::load();
    assert!(vectors.tokens.len() > 300 && vectors.key_sets.len() > 60);
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    let mut wrong: Vec<String> = vectors
        .tokens
        .iter()
        .filter_map(|case| check_token(&vectors, &keys, case))
        .collect();
    wrong.extend(vectors.key_sets.iter().filter_map(check_key_set));
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

/// The comparison itself works: every damaged test case is reported.
#[test]
fn every_damaged_test_case_is_noticed() {
    let vectors = Vectors::load();
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    for case in &vectors.tokens {
        let mut damaged = case.clone();
        damaged["token"] = if case["accept"] == true {
            let mut token = case["token"].as_str().expect("text").as_bytes().to_vec();
            let at = token.len() - 40;
            token[at] = if token[at] == b'A' { b'B' } else { b'A' };
            String::from_utf8(token).expect("ASCII").into()
        } else if case["reason"] == "token_size" {
            person(&vectors).into()
        } else {
            "".into()
        };
        assert!(
            check_token(&vectors, &keys, &damaged).is_some(),
            "{}",
            case["name"]
        );

        let mut damaged = case.clone();
        damaged["accept"] = (case["accept"] == false).into();
        assert!(
            check_token(&vectors, &keys, &damaged).is_some(),
            "{}",
            case["name"]
        );
        for expected in ["claims", "reason", "rule"] {
            let decides = match expected {
                "rule" => case["accept"] == false && case["name"] != "number_enormous",
                _ => case.get(expected).is_some(),
            };
            if decides {
                let mut damaged = case.clone();
                damaged[expected] = json!("other");
                assert!(
                    check_token(&vectors, &keys, &damaged).is_some(),
                    "{}",
                    case["name"]
                );
            }
        }
    }
}

#[test]
fn every_changed_bit_is_refused() {
    let vectors = Vectors::load();
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    let policy = default_policy(&vectors);
    let accepted = |token: &str| {
        verify_access_token(token.as_bytes(), &policy, |kid| keys.get(kid), vectors.now).is_ok()
    };
    let token = person(&vectors);
    assert!(accepted(&token));

    let parts: Vec<Vec<u8>> = token
        .split('.')
        .map(|part| URL_SAFE_NO_PAD.decode(part).expect("base64url"))
        .collect();
    let mut count = 0;
    for part in 0..3 {
        for bit in 0..parts[part].len() * 8 {
            let mut changed = parts.clone();
            changed[part][bit / 8] ^= 1 << (bit % 8);
            let text: Vec<String> = changed
                .iter()
                .map(|part| URL_SAFE_NO_PAD.encode(part))
                .collect();
            assert!(!accepted(&text.join(".")), "part {part}, bit {bit}");
            count += 1;
        }
    }
    assert!(count > 4000);

    // The text itself: a changed character may leave the decoded bytes as they were.
    for at in 0..token.len() {
        for bit in 0..7 {
            let mut text = token.clone().into_bytes();
            text[at] ^= 1 << bit;
            assert!(
                !accepted(std::str::from_utf8(&text).expect("ASCII")),
                "character {at}, bit {bit}"
            );
        }
    }
}

#[test]
fn garbage_does_not_panic_and_is_refused() {
    let vectors = Vectors::load();
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    let policy = default_policy(&vectors);
    let mut random = Random(20_261_222 + more_rounds().unwrap_or(0));
    let verify =
        |token: &[u8]| verify_access_token(token, &policy, |kid| keys.get(kid), vectors.now);

    let tokens: Vec<&[u8]> = vectors
        .tokens
        .iter()
        .map(|case| case["token"].as_str().expect("text").as_bytes())
        .collect();
    for _ in 0..rounds(50_000) {
        assert!(verify(&random.bytes(300)).is_err());

        let original = tokens[random.below(tokens.len())];
        let mut token = original.to_vec();
        random.damage(&mut token);
        // Damage can cancel itself out or repair a broken token, but never make a new good one.
        assert!(verify(&token).is_err() || tokens.contains(&token.as_slice()));
    }
    for _ in 0..rounds(20_000) {
        assert!(KeySet::from_json(&random.bytes(300)).is_err());
        let mut set = vectors.jwks.clone();
        random.damage(&mut set);
        let _ = KeySet::from_json(&set);
    }
}

#[test]
fn mldsa_changed_bits_are_refused() {
    let vectors = Vectors::load();
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    let policy = default_policy(&vectors);
    let accepted = |token: &str| {
        verify_access_token(token.as_bytes(), &policy, |kid| keys.get(kid), vectors.now).is_ok()
    };
    for name in ["person_mldsa44", "person_mldsa65"] {
        let case = vectors
            .tokens
            .iter()
            .find(|case| case["name"] == name)
            .expect("ML-DSA case");
        let token = case["token"].as_str().expect("text");
        assert!(accepted(token), "{name} should be accepted");

        let parts: Vec<Vec<u8>> = token
            .split('.')
            .map(|part| URL_SAFE_NO_PAD.decode(part).expect("base64url"))
            .collect();
        for (part_idx, step) in [(0usize, 1usize), (1, 13), (2, 257)] {
            for bit in (0..parts[part_idx].len() * 8).step_by(step) {
                let mut changed = parts.clone();
                changed[part_idx][bit / 8] ^= 1 << (bit % 8);
                let text: Vec<String> = changed
                    .iter()
                    .map(|part| URL_SAFE_NO_PAD.encode(part))
                    .collect();
                assert!(
                    !accepted(&text.join(".")),
                    "{name} part {part_idx} bit {bit}"
                );
            }
        }
    }
}

#[test]
fn garbage_with_a_good_signature_does_not_panic() {
    use aws_lc_rs::signature::{Ed25519KeyPair, KeyPair as _};
    let vectors = Vectors::load();
    let private = Ed25519KeyPair::from_seed_unchecked(&[1; 32]).expect("seed");
    let raw: [u8; 32] = private
        .public_key()
        .as_ref()
        .try_into()
        .expect("32-byte Ed25519 public key");
    let key = PublicKey::from_bytes(&raw).expect("a good key");
    let policy = default_policy(&vectors);
    let token = person(&vectors);
    let (header, rest) = token.split_once('.').expect("three parts");
    let payload = URL_SAFE_NO_PAD
        .decode(rest.split_once('.').expect("three parts").0)
        .expect("base64url");
    let mut random = Random(7 + more_rounds().unwrap_or(0));
    let mut accepted = 0;
    for _ in 0..rounds(20_000) {
        let mut payload = payload.clone();
        random.damage(&mut payload);
        let signed = format!("{header}.{}", URL_SAFE_NO_PAD.encode(&payload));
        let signature = URL_SAFE_NO_PAD.encode(private.sign(signed.as_bytes()).as_ref());
        let token = format!("{signed}.{signature}");
        if let Ok(caller) =
            verify_access_token(token.as_bytes(), &policy, |_| Some(key.clone()), vectors.now)
        {
            // Whatever was accepted is what an ordinary JSON parser reads.
            let plain: Value = serde_json::from_slice(&payload).expect("JSON");
            assert_eq!(plain["sub"], caller.sub);
            assert_eq!(plain["tenant_id"], caller.tenant_id);
            accepted += 1;
        }
    }
    assert!(accepted > 0, "some damage only touches free text");
}

#[test]
fn keys_can_change_between_two_calls() {
    let vectors = Vectors::load();
    let set = KeySet::from_json(&vectors.jwks).expect("a good set");
    let ring = RwLock::new(BTreeMap::from([(
        "access-1".to_owned(),
        set.get("access-1").expect("key"),
    )]));
    let policy = default_policy(&vectors);
    let token = person(&vectors);
    let verify = || {
        let find = |kid: &str| ring.read().expect("lock").get(kid).cloned();
        verify_access_token(token.as_bytes(), &policy, find, vectors.now).map_err(Refused::reason)
    };
    assert!(verify().is_ok());
    ring.write().expect("lock").clear();
    assert_eq!(verify().unwrap_err(), Reason::KeyUnknown);
    let other = set.get("access-2").expect("key");
    ring.write()
        .expect("lock")
        .insert("access-1".to_owned(), other);
    assert_eq!(verify().unwrap_err(), Reason::Signature);
}

#[test]
fn the_lower_layer_checks_form_and_signature_only() {
    let vectors = Vectors::load();
    let token = |name: &str| {
        let case = vectors
            .tokens
            .iter()
            .find(|case| case["name"] == name)
            .expect("the case");
        case["token"].as_str().expect("text").as_bytes().to_vec()
    };
    let keys: Value = serde_json::from_slice(
        &std::fs::read(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../vectors/keys.json"
        ))
        .expect("keys.json"),
    )
    .expect("JSON");
    let find = |kid: &str| {
        let entry = keys["keys"]
            .as_array()?
            .iter()
            .find(|key| key["kid"] == kid)?;
        if let Some(x) = entry["x"].as_str() {
            let bytes = URL_SAFE_NO_PAD.decode(x).ok()?;
            return PublicKey::from_raw(Algorithm::Ed25519, &bytes).ok();
        }
        let alg = Algorithm::from_jws_alg(entry["alg"].as_str()?)?;
        let bytes = URL_SAFE_NO_PAD.decode(entry["pub"].as_str()?).ok()?;
        PublicKey::from_raw(alg, &bytes).ok()
    };

    let id = verify_signed(&token("id_token"), "JWT", find).expect("a good ID token");
    assert_eq!(id.kid(), "id-1");
    let fields: Value = serde_json::from_slice(id.payload()).expect("JSON");
    assert_eq!(fields["token_use"], "id");
    let enrollment = token("token_of_another_typ");
    assert!(verify_signed(&enrollment, "mfa-enroll+jwt", find).is_ok());
    let mldsa44 = verify_signed(&token("person_mldsa44"), "at+jwt", find).expect("ML-DSA-44");
    assert_eq!(mldsa44.kid(), "mldsa44-1");
    let mldsa65 = verify_signed(&token("person_mldsa65"), "at+jwt", find).expect("ML-DSA-65");
    assert_eq!(mldsa65.kid(), "mldsa65-1");

    let reason =
        |name: &str, typ: &str| verify_signed(&token(name), typ, find).unwrap_err().reason();
    assert_eq!(reason("id_token", "at+jwt"), Reason::HeaderTyp);
    assert_eq!(reason("person", "JWT"), Reason::HeaderTyp);
    assert_eq!(reason("signed_by_stranger", "at+jwt"), Reason::Signature);
    assert_eq!(reason("same_name_twice", "at+jwt"), Reason::PayloadJson);
    // Time and fields are left to the caller.
    assert!(verify_signed(&token("expired"), "at+jwt", find).is_ok());
}

#[test]
fn a_policy_with_a_bad_setting_cannot_be_made() {
    let people = [PrincipalKind::Interactive];
    let good = || AccessPolicy::new("https://issuer.example", "api", &people).expect("good");
    assert!(AccessPolicy::new("", "api", &people).is_err());
    assert!(AccessPolicy::new("https://issuer.example", " ", &people).is_err());
    assert!(AccessPolicy::new("https://issuer.example", "api", &[]).is_err());
    assert!(good().require_tenant("main").is_err());
    assert!(
        good()
            .require_place("3C8E1F72-6A4B-4D29-B1C0-7E9F2A5D8C01")
            .is_err()
    );
    assert!(good().clock_skew_secs(-1).is_err() && good().clock_skew_secs(301).is_err());
    assert!(good().max_lifetime_secs(0).is_err() && good().max_lifetime_secs(3601).is_err());
    assert!(good().clock_skew_secs(300).is_ok() && good().max_lifetime_secs(1).is_ok());
}

#[test]
fn a_policy_without_settings_has_the_defaults_of_the_contract() {
    let vectors = Vectors::load();
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    let plain = &vectors.policies["default"];
    let text = |name: &str| plain[name].as_str().expect("text");
    let policy =
        AccessPolicy::new(text("issuer"), text("audience"), &PrincipalKind::ALL).expect("good");
    let token = person(&vectors);
    // The token is valid from `now - 10` to `now + 900`.
    let at = |offset: i64| {
        let now = vectors.now + offset;
        verify_access_token(token.as_bytes(), &policy, |kid| keys.get(kid), now).is_ok()
    };
    assert!(at(-40) && !at(-41));
    assert!(at(929) && !at(930));
    for name in ["longest_lifetime", "lifetime_one_second_too_long"] {
        let mut cases = vectors.tokens.iter();
        let case = cases.find(|case| case["name"] == name).expect("the case");
        let token = case["token"].as_str().expect("text").as_bytes();
        let answer = verify_access_token(token, &policy, |kid| keys.get(kid), vectors.now);
        assert_eq!(answer.is_ok(), case["accept"] == true, "{name}");
    }
}

#[test]
fn an_extreme_clock_does_not_overflow() {
    let vectors = Vectors::load();
    let keys = KeySet::from_json(&vectors.jwks).expect("a good set");
    let policy = default_policy(&vectors);
    let token = person(&vectors);
    let at = |now| {
        verify_access_token(token.as_bytes(), &policy, |kid| keys.get(kid), now)
            .unwrap_err()
            .reason()
    };
    assert_eq!(at(i64::MAX), Reason::Expired);
    assert_eq!(at(i64::MIN), Reason::IatInFuture);
}

#[test]
fn a_key_set_does_not_go_back() {
    let vectors = Vectors::load();
    assert_eq!(vectors.replacements.len(), 7);
    for case in &vectors.replacements {
        let set = |name: &str| {
            KeySet::from_json(case[name].as_str().expect("text").as_bytes()).expect("a good set")
        };
        let answer = set("current").may_be_replaced_by(&set("next"));
        assert_eq!(answer, case["accept"] == true, "{}", case["name"]);
    }
}
