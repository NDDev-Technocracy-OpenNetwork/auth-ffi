//! Removes the rules of the verifier one at a time and checks that the test tokens notice.
//!
//! This crate compiles the source files of `nddev-auth-verifier-core` once more, but with its
//! own `refuse.rs`, where a single refusal can be switched off. The verifier itself has no
//! such switch, and outside of tests this crate is empty.

#![cfg(test)]
#![allow(dead_code, rustdoc::broken_intra_doc_links)]

#[path = "../../auth-verifier-core/src/access.rs"]
mod access;
#[path = "../../auth-verifier-core/src/json.rs"]
mod json;
#[path = "../../auth-verifier-core/src/keys.rs"]
mod keys;
#[path = "../../auth-verifier-core/src/reason.rs"]
mod reason;
mod refuse;
#[path = "../../auth-verifier-core/src/signed.rs"]
mod signed;
#[path = "../../auth-verifier-core/tests/vectors/mod.rs"]
mod vectors;

use std::collections::BTreeSet;
use std::path::Path;
use std::thread;

use access::{AccessPolicy, PrincipalKind, verify_access_token};
use keys::KeySet;
use reason::Reason;
use vectors::Vectors;

vectors::define_check!();

fn first_difference(vectors: &vectors::Vectors) -> Option<String> {
    let keys = match KeySet::from_json(&vectors.jwks) {
        Ok(keys) => keys,
        Err(refused) => return Some(refused.to_string()),
    };
    let tokens = vectors
        .tokens
        .iter()
        .filter_map(|case| check_token(vectors, &keys, case));
    tokens
        .chain(vectors.key_sets.iter().filter_map(check_key_set))
        .next()
}

#[test]
fn every_refusal_in_the_source_is_reached() {
    let vectors = Vectors::load();
    assert_eq!(first_difference(&vectors), None);
    let seen = refuse::seen();

    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("../auth-verifier-core/src");
    let mut written = 0;
    for file in ["access.rs", "json.rs", "keys.rs", "signed.rs"] {
        let text = std::fs::read_to_string(source.join(file)).expect("the source of the verifier");
        for call in ["require(", "refuse(", "usable("] {
            written += text.matches(call).count();
        }
    }
    let places: BTreeSet<_> = seen.iter().map(|site| site.place).collect();
    assert_eq!(
        places.len(),
        written,
        "some refusals were never reached: {places:#?}"
    );

    let reasons: BTreeSet<&str> = seen.iter().map(|site| site.reason).collect();
    for reason in Reason::ALL {
        assert!(
            reasons.contains(reason.as_str()),
            "{reason} was never given"
        );
    }
}

#[test]
fn every_removed_rule_is_noticed() {
    let vectors = Vectors::load();
    assert_eq!(first_difference(&vectors), None);
    let sites: Vec<_> = refuse::seen().into_iter().collect();
    let workers = thread::available_parallelism()
        .map_or(2, usize::from)
        .min(8);

    let missed: Vec<_> = thread::scope(|scope| {
        let (vectors, sites) = (&vectors, &sites);
        let handles: Vec<_> = (0..workers)
            .map(|worker| {
                scope.spawn(move || {
                    let mine = sites.iter().skip(worker).step_by(workers);
                    mine.filter(|site| {
                        refuse::switch_off(**site);
                        first_difference(vectors).is_none()
                    })
                    .collect::<Vec<_>>()
                })
            })
            .collect();
        handles
            .into_iter()
            .flat_map(|h| h.join().expect("no panic"))
            .collect()
    });
    assert!(
        missed.is_empty(),
        "nobody notices when these are removed: {missed:#?}"
    );
    println!("{} removed rules, all noticed", sites.len());
}
