//! The whole set once more, signed for the current time, for programs that call the C ABI:
//! the library reads the system clock. The files are plain lines with tabs, so a test in C
//! does not need a JSON parser.
//!
//! - `policies.tsv`: name, `opens` or `refused`, policy as compact JSON.
//! - `tokens.tsv`: name, policy, `accepted` or the reason, token in hexadecimal, answer.

use std::fmt::Write as _;
use std::fs;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use serde_json::{Value, json};

use crate::mint::{Keys, PLACE, TENANT, quote};
use crate::{jwks, tokens};

/// Fields of the answer of the C ABI, in its order.
const ANSWER: [&str; 19] = [
    "kid",
    "iss",
    "aud",
    "sub",
    "client_id",
    "jti",
    "token_use",
    "principal_kind",
    "tenant_id",
    "place_id",
    "sid",
    "membership_ver",
    "auth_time",
    "iat",
    "nbf",
    "exp",
    "scopes",
    "amr",
    "cnf_jkt",
];

pub fn write(directory: &Path) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .expect("a clock after 1970");
    let set = tokens::build(
        i64::try_from(now.as_secs()).expect("a clock before 2^63"),
        true,
    );

    let mut policies = String::new();
    let mut line = |name: &str, opens: bool, policy: &str| {
        assert!(!policy.contains(['\t', '\n']), "{name}");
        let opens = if opens { "opens" } else { "refused" };
        writeln!(policies, "{name}\t{opens}\t{policy}").expect("memory");
    };
    let keys = Keys::new();
    let with_keys = |policy: &Value| {
        let mut policy = policy.clone();
        policy["static_jwks"] = jwks::access_keys(&keys);
        policy
    };
    for (name, policy) in &set.policies {
        line(name, true, &with_keys(policy).to_string());
    }
    for (name, opens, policy) in settings(&with_keys(&set.policies["default"])) {
        line(name, opens, &policy);
    }
    for case in jwks::cases(&keys) {
        let mut policy = set.policies["default"].clone();
        // As text, because some of the sets are not JSON.
        policy["static_jwks"] = case.jwks.into();
        line(
            &format!("jwks_{}", case.name),
            case.accept,
            &policy.to_string(),
        );
    }

    let mut lines = String::new();
    for case in &set.tokens {
        let answer = case.claims.as_ref().map_or_else(String::new, |claims| {
            let fields = ANSWER
                .iter()
                .filter_map(|name| Some(format!("{}:{}", quote(name), claims.get(name)?)));
            let fields: Vec<String> = fields.collect();
            assert_eq!(fields.len(), claims.len(), "{}", case.name);
            format!("{{\"schema_version\":3,{}}}", fields.join(","))
        });
        let token = case.token.bytes().fold(String::new(), |mut hex, byte| {
            write!(hex, "{byte:02x}").expect("memory");
            hex
        });
        let outcome = case.reason.as_deref().unwrap_or("accepted");
        writeln!(
            lines,
            "{}\t{}\t{outcome}\t{token}\t{answer}",
            case.name, case.policy
        )
        .expect("memory");
    }
    fs::create_dir_all(directory).expect("the directory can be made");
    fs::write(directory.join("policies.tsv"), policies).expect("writable");
    fs::write(directory.join("tokens.tsv"), lines).expect("writable");
}

/// Good and bad settings of the C ABI.
#[allow(clippy::too_many_lines)] // A list of cases.
fn settings(good: &Value) -> Vec<(&'static str, bool, String)> {
    let with = |name: &str, value: Value| {
        let mut policy = good.clone();
        policy[name] = value;
        policy.to_string()
    };
    let without = |name: &str| {
        let mut policy = good.clone();
        policy
            .as_object_mut()
            .expect("an object")
            .remove(name)
            .expect("a known setting");
        policy.to_string()
    };
    vec![
        ("setting_both_ids", true, {
            let mut policy = good.clone();
            policy["required_tenant_id"] = TENANT.into();
            policy["required_place_id"] = PLACE.into();
            policy.to_string()
        }),
        (
            "setting_shorter_limits",
            true,
            with("max_jwks_bytes", json!(8192)),
        ),
        // Settings of release 0.1. They must not be ignored.
        (
            "old_required_tenant",
            false,
            with("required_tenant", json!(TENANT)),
        ),
        (
            "old_required_purpose",
            false,
            with("required_purpose", json!("x")),
        ),
        (
            "old_allow_multiple_audiences",
            false,
            with("allow_multiple_audiences", json!(false)),
        ),
        (
            "old_max_token_bytes",
            false,
            with("max_token_bytes", json!(8192)),
        ),
        ("old_policy", false, without("allowed_principal_kinds")),
        (
            "setting_unknown",
            false,
            with("required_tenantid", json!(TENANT)),
        ),
        (
            "setting_twice",
            false,
            good.to_string()
                .replacen('{', "{\"clock_skew_secs\":300,", 1),
        ),
        ("setting_not_json", false, "{".to_owned()),
        ("setting_text_after_it", false, format!("{good} {good}")),
        ("without_issuer", false, without("issuer")),
        ("without_audience", false, without("audience")),
        ("without_keys", false, without("static_jwks")),
        ("issuer_empty", false, with("issuer", json!(""))),
        ("audience_null", false, with("audience", Value::Null)),
        // An empty variable in a configuration must not switch a check off.
        (
            "tenant_null",
            false,
            with("required_tenant_id", Value::Null),
        ),
        ("tenant_empty", false, with("required_tenant_id", json!(""))),
        (
            "tenant_in_capitals",
            false,
            with("required_tenant_id", json!(TENANT.to_uppercase())),
        ),
        ("place_null", false, with("required_place_id", Value::Null)),
        (
            "place_not_uuid",
            false,
            with("required_place_id", json!("main")),
        ),
        (
            "kinds_null",
            false,
            with("allowed_principal_kinds", Value::Null),
        ),
        (
            "kinds_empty",
            false,
            with("allowed_principal_kinds", json!([])),
        ),
        (
            "kinds_unknown",
            false,
            with("allowed_principal_kinds", json!(["interactive", "agent"])),
        ),
        (
            "kinds_guest",
            false,
            with("allowed_principal_kinds", json!(["guest"])),
        ),
        (
            "kinds_kiosk",
            false,
            with("allowed_principal_kinds", json!(["kiosk"])),
        ),
        (
            "kinds_text",
            false,
            with("allowed_principal_kinds", json!("interactive")),
        ),
        (
            "tolerance_too_large",
            false,
            with("clock_skew_secs", json!(301)),
        ),
        (
            "tolerance_negative",
            false,
            with("clock_skew_secs", json!(-1)),
        ),
        (
            "tolerance_fraction",
            false,
            with("clock_skew_secs", json!(1.5)),
        ),
        (
            "lifetime_zero",
            false,
            with("max_token_lifetime_secs", json!(0)),
        ),
        (
            "lifetime_too_long",
            false,
            with("max_token_lifetime_secs", json!(3601)),
        ),
        (
            "jwks_limit_too_large",
            false,
            with("max_jwks_keys", json!(65)),
        ),
        (
            "jwks_uri_http",
            false,
            with("jwks_uri", json!("http://issuer.example.test/jwks.json")),
        ),
        ("jwks_uri_null", false, with("jwks_uri", Value::Null)),
    ]
}
