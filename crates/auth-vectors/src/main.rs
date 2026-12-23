//! Writes the test data in `vectors/`. The same source always gives the same bytes
//! except for hedged FIPS 204 ML-DSA signatures, which `--check` validates structurally
//! and cryptographically.
//!
//! ```sh
//! cargo run -p auth-vectors             # write the files
//! cargo run -p auth-vectors -- --check  # compare the files with what would be written
//! cargo run -p auth-vectors -- --live <directory>  # for the C ABI, see live.rs
//! ```

#![forbid(unsafe_code)]

mod jwks;
mod live;
mod mint;
mod tokens;

use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use aws_lc_rs::signature::{KeyPair as _, ML_DSA_44, ML_DSA_65, UnparsedPublicKey};
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Serialize;
use serde_json::{Value, json};

use crate::mint::Keys;

fn directory() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../vectors")
}

fn files() -> Vec<(&'static str, String)> {
    fn text(document: &impl Serialize) -> String {
        let mut out = serde_json::to_string_pretty(document).expect("serializable");
        out.push('\n');
        out
    }
    let keys = Keys::new();
    vec![
        ("keys.json", text(&jwks::test_keys(&keys))),
        ("jwks.json", text(&jwks::access_keys(&keys))),
        (
            "jwks-cases.json",
            text(&json!({
                "contract_version": 3,
                "key_sets": jwks::cases(&keys),
                "replacements": jwks::replacements(&keys),
            })),
        ),
        ("tokens.json", text(&tokens::build(mint::NOW, false))),
    ]
}

/// Checks whether a committed `tokens.json` matches the freshly generated set.
///
/// Ed25519 signatures are deterministic and compared byte-for-byte. FIPS 204 ML-DSA
/// signing in AWS-LC is hedged (randomized), so ML-DSA tokens are checked for identical
/// metadata, identical `header.payload`, identical decoded signature byte length, and
/// matching cryptographic validity under the public test keys.
fn tokens_file_matches(committed_text: &str, expected_text: &str) -> bool {
    if committed_text == expected_text {
        return true;
    }
    if !committed_text.ends_with('\n') {
        return false;
    }
    let got_lines: Vec<&str> = committed_text.lines().collect();
    let exp_lines: Vec<&str> = expected_text.lines().collect();
    if got_lines.len() != exp_lines.len() {
        return false;
    }
    for (got_line, exp_line) in got_lines.iter().zip(exp_lines.iter()) {
        if got_line != exp_line && !got_line.trim_start().starts_with("\"token\": ") {
            return false;
        }
    }
    let Ok(committed): Result<Value, _> = serde_json::from_str(committed_text) else {
        return false;
    };
    let expected: Value = serde_json::from_str(expected_text).expect("generated JSON");
    if committed["contract_version"] != expected["contract_version"]
        || committed["now"] != expected["now"]
        || committed["policies"] != expected["policies"]
    {
        return false;
    }
    let (Some(got_list), Some(exp_list)) =
        (committed["tokens"].as_array(), expected["tokens"].as_array())
    else {
        return false;
    };
    if got_list.len() != exp_list.len() {
        return false;
    }
    let keys = Keys::new();
    for (got, exp) in got_list.iter().zip(exp_list.iter()) {
        if got == exp {
            continue;
        }
        let (Some(got_obj), Some(exp_obj)) = (got.as_object(), exp.as_object()) else {
            return false;
        };
        if got_obj.len() != exp_obj.len() {
            return false;
        }
        for (k, v) in exp_obj {
            if k != "token" && got_obj.get(k) != Some(v) {
                return false;
            }
        }
        let (Some(got_tok), Some(exp_tok)) = (got["token"].as_str(), exp["token"].as_str()) else {
            return false;
        };
        if !mldsa_token_equivalent(got_tok, exp_tok, exp["accept"] == true, &keys) {
            return false;
        }
    }
    true
}

fn mldsa_token_equivalent(got: &str, exp: &str, accept: bool, keys: &Keys) -> bool {
    let (Some((got_in, got_sig)), Some((exp_in, exp_sig))) =
        (got.rsplit_once('.'), exp.rsplit_once('.'))
    else {
        return false;
    };
    if got_in != exp_in {
        return false;
    }
    let (Ok(got_bytes), Ok(exp_bytes)) = (
        URL_SAFE_NO_PAD.decode(got_sig),
        URL_SAFE_NO_PAD.decode(exp_sig),
    ) else {
        return false;
    };
    // Only ML-DSA signatures (2420 or 3309 bytes, or +/-1 length tests) may vary across runs.
    let is_mldsa_len = matches!(exp_bytes.len(), 2419..=2421 | 3308..=3310);
    if !is_mldsa_len || got_bytes.len() != exp_bytes.len() {
        return false;
    }
    if !accept {
        return true;
    }
    let header_b64 = got_in.split('.').next().unwrap_or_default();
    let Ok(header_bytes) = URL_SAFE_NO_PAD.decode(header_b64) else {
        return false;
    };
    let Ok(header): Result<Value, _> = serde_json::from_slice(&header_bytes) else {
        return false;
    };
    match (header["alg"].as_str(), header["kid"].as_str()) {
        (Some("ML-DSA-44"), Some("mldsa44-1")) => {
            UnparsedPublicKey::new(&ML_DSA_44, keys.mldsa44_1.public_key().as_ref())
                .verify(got_in.as_bytes(), &got_bytes)
                .is_ok()
        }
        (Some("ML-DSA-65"), Some("mldsa65-1")) => {
            UnparsedPublicKey::new(&ML_DSA_65, keys.mldsa65_1.public_key().as_ref())
                .verify(got_in.as_bytes(), &got_bytes)
                .is_ok()
        }
        _ => false,
    }
}

/// Names of the files that differ from what this program would write.
fn outdated() -> Vec<&'static str> {
    files()
        .into_iter()
        .filter(|(name, expected)| {
            let Ok(committed) = fs::read_to_string(directory().join(name)) else {
                return true;
            };
            if *name == "tokens.json" {
                !tokens_file_matches(&committed, expected)
            } else {
                committed != *expected
            }
        })
        .map(|(name, _)| name)
        .collect()
}

fn main() -> ExitCode {
    let arguments: Vec<String> = std::env::args().skip(1).collect();
    match arguments
        .iter()
        .map(String::as_str)
        .collect::<Vec<_>>()
        .as_slice()
    {
        [] => {
            for (name, content) in files() {
                fs::write(directory().join(name), content).expect("vectors/ is writable");
            }
            ExitCode::SUCCESS
        }
        ["--check"] => {
            let outdated = outdated();
            for name in &outdated {
                eprintln!("vectors/{name} is not what this program writes");
            }
            ExitCode::from(u8::from(!outdated.is_empty()))
        }
        ["--live", directory] => {
            live::write(directory.as_ref());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: auth-vectors [--check | --live <directory>]");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    const CONTRACT: &str = include_str!("../../../docs/access-token.md");

    /// Rule ids and reasons from the tables of the contract.
    fn contract() -> (BTreeSet<String>, BTreeSet<String>) {
        let mut rules = BTreeSet::new();
        let mut reasons = BTreeSet::from(["header_json".to_owned(), "payload_json".to_owned()]);
        for line in CONTRACT.lines() {
            let cells: Vec<&str> = line.split('|').map(str::trim).collect();
            let Some(id) = cells
                .get(1)
                .and_then(|c| c.strip_prefix('`')?.strip_suffix('`'))
            else {
                continue;
            };
            let is_rule = id.len() >= 2
                && id.starts_with(|c: char| c.is_ascii_uppercase())
                && id[1..].bytes().all(|b| b.is_ascii_digit());
            if !is_rule {
                continue;
            }
            assert!(rules.insert(id.to_owned()), "rule {id} is defined twice");
            if cells.len() == 5 {
                reasons.extend(cells[3].split('`').skip(1).step_by(2).map(str::to_owned));
            }
        }
        (rules, reasons)
    }

    #[test]
    fn files_are_what_the_program_writes() {
        assert_eq!(
            outdated(),
            Vec::<&str>::new(),
            "run: cargo run -p auth-vectors"
        );
    }

    #[test]
    fn every_rule_and_reason_of_the_contract_has_a_test() {
        let (rules, reasons) = contract();
        assert!(rules.len() > 40, "the tables were not read: {rules:?}");
        let tokens = tokens::build(mint::NOW, false).tokens;
        let sets = jwks::cases(&Keys::new());

        let refused = tokens.iter().filter(|case| !case.accept);
        let mut used: BTreeSet<String> = refused
            .clone()
            .map(|case| case.rule.expect("a refused token has a rule").to_owned())
            .collect();
        used.extend(sets.iter().map(|case| case.rule.to_owned()));
        used.extend(
            jwks::replacements(&Keys::new())
                .iter()
                .map(|case| case.rule.to_owned()),
        );
        assert_eq!(used, rules);

        let mut given: BTreeSet<String> = refused
            .map(|case| case.reason.clone().expect("a refused token has a reason"))
            .collect();
        given.extend(
            sets.iter()
                .filter_map(|case| case.reason.map(str::to_owned)),
        );
        assert_eq!(given, reasons);
    }

    #[test]
    fn names_are_unique_and_policies_exist() {
        let set = tokens::build(mint::NOW, false);
        let names: BTreeSet<&str> = set.tokens.iter().map(|case| case.name.as_str()).collect();
        assert_eq!(names.len(), set.tokens.len());
        let used: BTreeSet<&str> = set.tokens.iter().map(|case| case.policy).collect();
        assert_eq!(used, set.policies.keys().copied().collect());
        let sets = jwks::cases(&Keys::new());
        let names: BTreeSet<&str> = sets.iter().map(|case| case.name.as_str()).collect();
        assert_eq!(names.len(), sets.len());
        for case in &set.tokens {
            assert_eq!(case.accept, case.claims.is_some(), "{}", case.name);
            assert_eq!(case.accept, case.reason.is_none(), "{}", case.name);
        }
    }

    #[test]
    fn small_order_points_are_points_of_small_order() {
        for case in jwks::cases(&Keys::new()) {
            if case.name.starts_with("small_order") || case.name == "x_is_not_a_point" {
                let set: serde_json::Value = serde_json::from_str(&case.jwks).expect("JSON");
                let x = mint::unb64(set["keys"][0]["x"].as_str().expect("x"));
                let key = ed25519_dalek::VerifyingKey::from_bytes(&x.try_into().expect("32 bytes"));
                match key {
                    Ok(key) => assert!(key.is_weak(), "{}", case.name),
                    Err(_) => assert!(
                        case.name == "x_is_not_a_point" || case.name.ends_with("sign_bit"),
                        "{}",
                        case.name
                    ),
                }
            }
        }
    }
}
