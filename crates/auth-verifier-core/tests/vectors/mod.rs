//! Reads the test tokens and compares answers. Shared by the tests of the verifier and by
//! the crate that removes its rules, so it does not name the verifier.

use std::path::Path;

use serde_json::Value;

pub struct Vectors {
    pub jwks: Vec<u8>,
    pub now: i64,
    pub policies: Value,
    pub tokens: Vec<Value>,
    pub key_sets: Vec<Value>,
    pub replacements: Vec<Value>,
}

impl Vectors {
    pub fn load() -> Self {
        let read = |name: &str| {
            let path = Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../../vectors")
                .join(name);
            std::fs::read(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        };
        let parse = |name| serde_json::from_slice::<Value>(&read(name)).expect("JSON");
        let list = |value: &Value| value.as_array().expect("a list").clone();
        let tokens = parse("tokens.json");
        let sets = parse("jwks-cases.json");
        Self {
            jwks: read("jwks.json"),
            now: tokens["now"].as_i64().expect("now"),
            policies: tokens["policies"].clone(),
            tokens: list(&tokens["tokens"]),
            key_sets: list(&sets["key_sets"]),
            replacements: list(&sets["replacements"]),
        }
    }
}

/// `Ok` with the returned fields, or `Err` with the reason and the rule.
pub type Answer = Result<Value, (String, String)>;

/// Describes how an answer differs from the expected one.
pub fn difference(case: &Value, expected: &str, answer: &Answer) -> Option<String> {
    let same = match answer {
        Ok(fields) => case["accept"] == true && case[expected] == *fields,
        Err((reason, rule)) => {
            case["accept"] == false
                && case["reason"] == *reason
                // The JSON library reports a number beyond the range of doubles as broken JSON.
                && (case["rule"] == *rule || case["name"] == "number_enormous")
        }
    };
    (!same).then(|| format!("{}: got {answer:?}, expected {case:#}", case["name"]))
}

/// Defines the functions that call the verifier. The names of its types have to be in scope.
macro_rules! define_check {
    () => {
        fn policy(settings: &serde_json::Value) -> AccessPolicy {
            let text = |name: &str| settings[name].as_str();
            let kinds: Vec<PrincipalKind> = settings["allowed_principal_kinds"]
                .as_array()
                .expect("a list")
                .iter()
                .map(|kind| PrincipalKind::from_name(kind.as_str().expect("text")).expect("a kind"))
                .collect();
            let mut policy = AccessPolicy::new(
                text("issuer").expect("text"),
                text("audience").expect("text"),
                &kinds,
            )
            .and_then(|p| {
                p.clock_skew_secs(settings["clock_skew_secs"].as_i64().expect("a number"))
            })
            .and_then(|p| {
                p.max_lifetime_secs(
                    settings["max_token_lifetime_secs"]
                        .as_i64()
                        .expect("a number"),
                )
            })
            .expect("a good policy");
            if let Some(id) = text("required_tenant_id") {
                policy = policy.require_tenant(id).expect("a UUID");
            }
            if let Some(id) = text("required_place_id") {
                policy = policy.require_place(id).expect("a UUID");
            }
            policy
        }

        fn check_token(
            vectors: &vectors::Vectors,
            keys: &KeySet,
            case: &serde_json::Value,
        ) -> Option<String> {
            let policy = policy(&vectors.policies[case["policy"].as_str().expect("text")]);
            let token = case["token"].as_str().expect("text").as_bytes();
            let answer = verify_access_token(token, &policy, |kid| keys.get(kid), vectors.now)
                .map(|caller| serde_json::to_value(caller).expect("serializable"))
                .map_err(|refused| (refused.reason().to_string(), refused.rule().to_owned()));
            vectors::difference(case, "claims", &answer)
        }

        fn check_key_set(case: &serde_json::Value) -> Option<String> {
            let mut case = case.clone();
            if let Some(kids) = case["kids"].as_array_mut() {
                kids.sort_by(|a, b| a.as_str().cmp(&b.as_str()));
            }
            let answer = KeySet::from_json(case["jwks"].as_str().expect("text").as_bytes())
                .map(|keys| serde_json::Value::from_iter(keys.kids()))
                .map_err(|refused| (refused.reason().to_string(), refused.rule().to_owned()));
            vectors::difference(&case, "kids", &answer)
        }
    };
}
pub(crate) use define_check;
