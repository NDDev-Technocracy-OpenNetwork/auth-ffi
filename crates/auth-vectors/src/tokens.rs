//! Every test token with the answer the contract demands.

// The functions are long because they are lists of cases.
#![allow(clippy::too_many_lines)]

use std::collections::BTreeMap;

use serde::Serialize;
use serde_json::{Value, json};

use crate::jwks::{SMALL_ORDER, unhex};
use crate::mint::{
    AUDIENCE, CNF_JKT, Fields, ISSUER, JTI, Keys, OTHER_PLACE, OTHER_TENANT, PERSON, PLACE,
    TENANT, add_group_order, b64, hmac_sha256, loosen, quote, seal, sign, sign_pqdsa, sign_with_r,
    unb64,
};

const MAX_TOKEN_BYTES: usize = 8192;
const MAX_INTEGER: i64 = 9_007_199_254_740_991;

/// Fields a verifier returns, in the order of the contract.
const RETURNED: [&str; 17] = [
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
];

#[derive(Serialize)]
pub struct Case {
    pub name: String,
    pub class: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub rule: Option<&'static str>,
    pub policy: &'static str,
    pub why: String,
    pub accept: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub claims: Option<BTreeMap<&'static str, Value>>,
    pub token: String,
}

#[derive(Serialize)]
pub struct TokenSet {
    pub contract_version: u32,
    pub now: i64,
    pub policies: BTreeMap<&'static str, Value>,
    pub tokens: Vec<Case>,
}

/// Who could make a refused token.
const FORGED: &str = "forged";
const MISPLACED: &str = "misplaced";
const MALFORMED: &str = "malformed";

struct Builder {
    keys: Keys,
    now: i64,
    live: bool,
    cases: Vec<Case>,
}

/// `live` keeps at least a minute of distance to every limit that the running clock could cross
/// between writing the tokens and checking them.
pub fn build(now: i64, live: bool) -> TokenSet {
    let mut set = Builder {
        keys: Keys::new(),
        now,
        live,
        cases: Vec::new(),
    };
    set.accepted();
    set.text_form();
    set.header();
    set.signature();
    set.strict_json();
    set.claims();
    set.claims_by_kind();
    set.values();
    set.time();
    set.policy();
    set.order_of_checks();
    TokenSet {
        contract_version: 3,
        now,
        policies: policies(),
        tokens: set.cases,
    }
}

fn policies() -> BTreeMap<&'static str, Value> {
    let all = json!(["interactive", "service"]);
    let base = |kinds: &Value, more: Value| {
        let mut policy = json!({
            "issuer": ISSUER,
            "audience": AUDIENCE,
            "allowed_principal_kinds": kinds,
            "clock_skew_secs": 30,
            "max_token_lifetime_secs": 3600,
        });
        for (name, value) in more.as_object().expect("an object") {
            policy[name] = value.clone();
        }
        policy
    };
    BTreeMap::from([
        ("default", base(&all, json!({}))),
        ("people_only", base(&json!(["interactive"]), json!({}))),
        ("services_only", base(&json!(["service"]), json!({}))),
        (
            "one_tenant",
            base(&all, json!({"required_tenant_id": TENANT})),
        ),
        ("one_place", base(&all, json!({"required_place_id": PLACE}))),
        ("no_tolerance", base(&all, json!({"clock_skew_secs": 0}))),
        (
            "short_lifetime",
            base(&all, json!({"max_token_lifetime_secs": 300})),
        ),
    ])
}

fn returned_claims(fields: &Fields, kid: &str) -> BTreeMap<&'static str, Value> {
    let mut out = BTreeMap::from([
        ("kid", json!(kid)),
        ("scopes", json!([])),
        ("amr", json!([])),
    ]);
    for name in RETURNED {
        if let Some(raw) = fields.get(name) {
            out.insert(
                name,
                serde_json::from_str(raw).expect("accepted fields are valid JSON"),
            );
        }
    }
    if let Some(raw) = fields.get("cnf") {
        let cnf: Value = serde_json::from_str(raw).expect("accepted cnf is valid JSON");
        if let Some(jkt) = cnf.get("jkt").and_then(Value::as_str) {
            out.insert("cnf_jkt", json!(jkt));
        }
    }
    out
}

impl Builder {
    fn push(
        &mut self,
        name: &str,
        class: &'static str,
        rule: Option<&'static str>,
        policy: &'static str,
        why: &str,
        token: String,
    ) -> &mut Case {
        self.cases.push(Case {
            name: name.to_owned(),
            class,
            rule,
            policy,
            why: why.to_owned(),
            accept: false,
            reason: None,
            claims: None,
            token,
        });
        self.cases.last_mut().expect("just pushed")
    }

    /// An accepted token made of `fields`.
    fn accept(
        &mut self,
        name: &str,
        rule: Option<&'static str>,
        policy: &'static str,
        fields: &Fields,
        why: &str,
    ) {
        let token = self.mint(fields);
        self.accept_token(name, rule, policy, fields, "access-1", token, why);
    }

    #[allow(clippy::too_many_arguments)]
    fn accept_token(
        &mut self,
        name: &str,
        rule: Option<&'static str>,
        policy: &'static str,
        fields: &Fields,
        kid: &str,
        token: String,
        why: &str,
    ) {
        let claims = returned_claims(fields, kid);
        let case = self.push(name, "valid", rule, policy, why, token);
        case.accept = true;
        case.claims = Some(claims);
    }

    fn refuse(
        &mut self,
        name: &str,
        class: &'static str,
        rule: &'static str,
        reason: &str,
        token: String,
        why: &str,
    ) {
        self.push(name, class, Some(rule), "default", why, token)
            .reason = Some(reason.to_owned());
    }

    /// A token that only the holder of our key can make, refused because of its fields.
    fn refuse_fields(
        &mut self,
        name: &str,
        rule: &'static str,
        reason: &str,
        fields: &Fields,
        why: &str,
    ) {
        let token = self.mint(fields);
        self.refuse(name, MALFORMED, rule, reason, token, why);
    }

    fn mint(&self, fields: &Fields) -> String {
        sign(
            Fields::header("access-1").json(),
            fields.json(),
            &self.keys.access_1,
        )
    }

    fn mint_payload(&self, payload: impl AsRef<[u8]>) -> String {
        sign(
            Fields::header("access-1").json(),
            payload,
            &self.keys.access_1,
        )
    }

    fn mint_header(&self, header: impl AsRef<[u8]>) -> String {
        let now = self.now;
        sign(header, Fields::person(now).json(), &self.keys.access_1)
    }

    /// A person's token of exactly `length` bytes, filled up with an unknown field.
    /// The shorter header with `EdDSA` cannot give 8192: base64url never has 4n + 1 characters.
    fn sized(&self, length: usize) -> String {
        let now = self.now;
        let header = Fields::header("access-1").text("alg", "Ed25519").json();
        let filled = |n: usize| {
            let payload = Fields::person(now).text("padding", &"x".repeat(n)).json();
            sign(&header, payload, &self.keys.access_1)
        };
        let near = (length - filled(0).len()) / 4 * 3;
        (near.saturating_sub(4)..near + 8)
            .map(filled)
            .find(|token| token.len() == length)
            .expect("this length can be reached")
    }

    fn accepted(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        self.accept(
            "person",
            None,
            "default",
            &person,
            "A person's token with every field.",
        );
        self.accept(
            "service",
            None,
            "default",
            &Fields::service(now),
            "A service has no session and here no place.",
        );
        self.accept(
            "person_minimal",
            None,
            "default",
            &person.clone().without("scopes").without("amr"),
            "Without scopes and amr. The answer has empty lists.",
        );
        self.accept(
            "service_with_place",
            None,
            "default",
            &Fields::service(now).text("place_id", PLACE),
            "A service may be bound to a place.",
        );
        self.accept(
            "service_with_empty_scopes",
            None,
            "default",
            &Fields::service(now).raw("scopes", "[]"),
            "A service must have the list, but it may be empty.",
        );
        let cnf_json = format!(r#"{{"jkt":{}}}"#, quote(CNF_JKT));
        self.accept(
            "person_with_cnf_jkt",
            Some("C15"),
            "default",
            &person.clone().raw("cnf", &cnf_json),
            "A person's token bound to a DPoP key thumbprint (RFC 9449).",
        );
        self.accept(
            "service_with_cnf_jkt",
            Some("C15"),
            "default",
            &Fields::service(now).raw("cnf", &cnf_json),
            "A service token bound to a DPoP key thumbprint.",
        );
        self.accept_token(
            "person_mldsa44",
            Some("H3"),
            "default",
            &person,
            "mldsa44-1",
            sign_pqdsa(
                Fields::header_with_alg("ML-DSA-44", "mldsa44-1").json(),
                person.json(),
                &self.keys.mldsa44_1,
            ),
            "A person's token signed with ML-DSA-44 (RFC 9964).",
        );
        self.accept_token(
            "service_mldsa44",
            None,
            "default",
            &Fields::service(now),
            "mldsa44-1",
            sign_pqdsa(
                Fields::header_with_alg("ML-DSA-44", "mldsa44-1").json(),
                Fields::service(now).json(),
                &self.keys.mldsa44_1,
            ),
            "A service token signed with ML-DSA-44 (RFC 9964).",
        );
        self.accept_token(
            "person_mldsa65",
            Some("H3"),
            "default",
            &person,
            "mldsa65-1",
            sign_pqdsa(
                Fields::header_with_alg("ML-DSA-65", "mldsa65-1").json(),
                person.json(),
                &self.keys.mldsa65_1,
            ),
            "A person's token signed with ML-DSA-65 (RFC 9964).",
        );
        self.accept_token(
            "service_mldsa65",
            None,
            "default",
            &Fields::service(now),
            "mldsa65-1",
            sign_pqdsa(
                Fields::header_with_alg("ML-DSA-65", "mldsa65-1").json(),
                Fields::service(now).json(),
                &self.keys.mldsa65_1,
            ),
            "A service token signed with ML-DSA-65 (RFC 9964).",
        );
        let person_cnf = person.clone().raw("cnf", &cnf_json);
        self.accept_token(
            "person_mldsa44_with_cnf_jkt",
            None,
            "default",
            &person_cnf,
            "mldsa44-1",
            sign_pqdsa(
                Fields::header_with_alg("ML-DSA-44", "mldsa44-1").json(),
                person_cnf.json(),
                &self.keys.mldsa44_1,
            ),
            "ML-DSA-44 token with DPoP confirmation thumbprint.",
        );
        self.accept_token(
            "person_mldsa65_with_cnf_jkt",
            None,
            "default",
            &person_cnf,
            "mldsa65-1",
            sign_pqdsa(
                Fields::header_with_alg("ML-DSA-65", "mldsa65-1").json(),
                person_cnf.json(),
                &self.keys.mldsa65_1,
            ),
            "ML-DSA-65 token with DPoP confirmation thumbprint.",
        );
        self.accept(
            "root_place",
            None,
            "default",
            &person.clone().text("place_id", TENANT),
            "At the level of the whole organization the place may equal the organization.",
        );
        self.accept(
            "unknown_fields",
            None,
            "default",
            &person
                .clone()
                .raw("new_field", r#"{"a":[1,true,null,"b"]}"#)
                .raw("roles", r#"["admin"]"#)
                .text("tenant", "other")
                .text("scope", "write")
                .text("nonce", "n"),
            "Unknown fields are ignored and not returned.",
        );
        self.accept(
            "unicode",
            None,
            "default",
            &person
                .clone()
                .text("sub", include_str!("../testdata/ru/subject.txt"))
                .text("client_id", "a \"quoted\" \\ name / slash"),
            "Text is returned as it is, without Unicode normalization.",
        );
        self.accept_token(
            "second_key",
            None,
            "default",
            &person,
            "access-2",
            sign(
                Fields::header("access-2").json(),
                person.json(),
                &self.keys.access_2,
            ),
            "Signed with the next key while both are published.",
        );
        self.accept_token(
            "alg_ed25519",
            Some("H3"),
            "default",
            &person,
            "access-1",
            sign(
                Fields::header("access-1").text("alg", "Ed25519").json(),
                person.json(),
                &self.keys.access_1,
            ),
            "The new name of the same algorithm from RFC 9864.",
        );
        self.accept_token(
            "header_in_another_order",
            None,
            "default",
            &person,
            "access-1",
            self.mint_header(r#"{"kid":"access-1","typ":"at+jwt","alg":"EdDSA"}"#),
            "The order of header fields means nothing.",
        );
        let longest = self.sized(MAX_TOKEN_BYTES);
        self.accept_token(
            "longest_token",
            Some("T1"),
            "default",
            &person,
            "access-1",
            longest,
            "Exactly 8192 bytes.",
        );
    }

    fn text_form(&mut self) {
        let now = self.now;
        let good = self.mint(&Fields::person(now));
        let (input, signature) = good.rsplit_once('.').expect("three parts");
        let (header, payload) = input.split_once('.').expect("three parts");

        self.refuse(
            "empty_token",
            FORGED,
            "T1",
            "token_size",
            String::new(),
            "No bytes at all.",
        );
        let token = self.sized(MAX_TOKEN_BYTES + 1);
        self.refuse(
            "token_one_byte_too_long",
            MALFORMED,
            "T1",
            "token_size",
            token,
            "8193 bytes, otherwise a good token.",
        );
        self.refuse(
            "huge_token",
            FORGED,
            "T1",
            "token_size",
            format!("{input}{}.{signature}", "A".repeat(20_000)),
            "A stranger sends 20 kilobytes. The verifier does not parse them.",
        );

        for (name, token, why) in [
            ("one_part", header.to_owned(), "No dots."),
            (
                "two_parts",
                input.to_owned(),
                "The signature is cut off together with its dot.",
            ),
            ("four_parts", format!("{good}.x"), "A fourth part."),
            (
                "dot_at_the_end",
                format!("{good}."),
                "An empty fourth part.",
            ),
            (
                "empty_header",
                format!(".{payload}.{signature}"),
                "Nothing before the first dot.",
            ),
            (
                "empty_payload",
                format!("{header}..{signature}"),
                "Nothing between the dots.",
            ),
            (
                "empty_signature",
                format!("{input}."),
                "Nothing after the last dot.",
            ),
        ] {
            self.refuse(name, FORGED, "T2", "token_format", token, why);
        }

        let middle = signature.len() / 2;
        for (name, token, why) in [
            (
                "space_before_token",
                format!(" {good}"),
                "A space is not base64url.",
            ),
            (
                "newline_after_token",
                format!("{good}\n"),
                "Many decoders skip a newline.",
            ),
            (
                "space_inside_signature",
                format!("{input}.{} {}", &signature[..middle], &signature[middle..]),
                "Many decoders skip a space.",
            ),
            (
                "signature_with_padding",
                format!("{good}=="),
                "Padding is not used in JWT.",
            ),
            (
                "header_with_padding",
                format!("{header}=.{payload}.{signature}"),
                "Padding is not used in JWT.",
            ),
            (
                "signature_with_loose_bits",
                format!("{input}.{}", loosen(signature)),
                "The same signature written in another way: unused bits of the last character are set.",
            ),
            (
                "non_ascii_character",
                format!("{input}.é{signature}"),
                "A letter outside base64url.",
            ),
        ] {
            self.refuse(name, FORGED, "T3", "token_encoding", token, why);
        }
        let impossible = format!("{input}.{}", &signature[..85]);
        self.refuse(
            "impossible_base64_length",
            FORGED,
            "T3",
            "token_encoding",
            impossible,
            "85 characters cannot be the base64url form of anything.",
        );

        let (input, signature) = (0..999)
            .map(|n| self.mint(&Fields::person(now).text("jti", &format!("token-{n}"))))
            .find_map(|token| {
                let (input, signature) = token.rsplit_once('.')?;
                (signature.contains('-') && signature.contains('_'))
                    .then(|| (input.to_owned(), signature.to_owned()))
            })
            .expect("such a signature is common");
        self.refuse(
            "signature_in_plain_base64",
            FORGED,
            "T3",
            "token_encoding",
            format!("{input}.{}", signature.replace('-', "+").replace('_', "/")),
            "The signature is right, but written with + and / instead of - and _.",
        );
        let payload = (0..3)
            .map(|n| b64(Fields::person(now).text("padding", &"x".repeat(n)).json()))
            .find(|part| part.len() % 4 != 0)
            .expect("one of three lengths leaves unused bits");
        let token = seal(
            &format!("{header}.{}", loosen(&payload)),
            &self.keys.access_1,
        );
        self.refuse(
            "payload_with_loose_bits",
            MALFORMED,
            "T3",
            "token_encoding",
            token,
            "Our key signed a payload whose last character has unused bits set.",
        );
    }

    fn header(&mut self) {
        let now = self.now;
        let header = || Fields::header("access-1");
        let public = b64(self.keys.access_1.verifying_key().as_bytes());
        let jwk = format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{public}"}}"#);
        for (name, fields, why) in [
            (
                "header_without_alg",
                header().without("alg"),
                "alg is required.",
            ),
            (
                "header_without_typ",
                header().without("typ"),
                "typ is required.",
            ),
            (
                "header_without_kid",
                header().without("kid"),
                "kid is required, even if there is only one key.",
            ),
            (
                "header_alg_is_null",
                header().raw("alg", "null"),
                "alg must be a string.",
            ),
            (
                "header_typ_is_list",
                header().raw("typ", r#"["at+jwt"]"#),
                "typ must be a string.",
            ),
            (
                "header_kid_is_number",
                header().raw("kid", "1"),
                "kid must be a string.",
            ),
            (
                "header_crit_unknown",
                header().raw("crit", r#"["x"]"#).raw("x", "1"),
                "crit demands support for something unknown.",
            ),
            (
                "header_crit_empty",
                header().raw("crit", "[]"),
                "crit is not used in this contract.",
            ),
            (
                "header_b64_false",
                header().raw("crit", r#"["b64"]"#).raw("b64", "false"),
                "b64 changes which bytes are signed.",
            ),
            (
                "header_jwk_ours",
                header().raw("jwk", jwk),
                "A key inside the token, even our own.",
            ),
            (
                "header_jku_ours",
                header().text("jku", "https://issuer.example.test/jwks.json"),
                "A key address inside the token.",
            ),
            (
                "header_x5c",
                header().raw("x5c", r#"["AAAA"]"#),
                "A certificate inside the token.",
            ),
            (
                "header_unknown_field",
                header().raw("zzz", "1"),
                "Unlike in the payload, unknown fields are refused.",
            ),
        ] {
            let token = self.mint_header(fields.json());
            self.refuse(name, MALFORMED, "H1", "header_fields", token, why);
        }
        let stranger = &self.keys.stranger;
        let payload = Fields::person(now).json();
        let evil = b64(stranger.verifying_key().as_bytes());
        let forged = [
            (
                "header_jwk_of_stranger",
                sign(
                    header()
                        .raw(
                            "jwk",
                            format!(r#"{{"kty":"OKP","crv":"Ed25519","x":"{evil}"}}"#),
                        )
                        .json(),
                    &payload,
                    stranger,
                ),
                "A stranger signs and sends the matching key inside the token.",
            ),
            (
                "header_jku_of_stranger",
                sign(
                    header()
                        .text("jku", "https://evil.example.test/jwks.json")
                        .json(),
                    &payload,
                    stranger,
                ),
                "A stranger signs and points to the address of the matching key.",
            ),
            (
                "header_without_kid_of_stranger",
                sign(header().without("kid").json(), &payload, stranger),
                "A stranger hopes the verifier tries every key.",
            ),
        ];
        for (name, token, why) in forged {
            self.refuse(name, FORGED, "H1", "header_fields", token, why);
        }

        for (name, typ, why) in [
            ("typ_in_capitals", "AT+JWT", "Letter case matters."),
            (
                "typ_with_media_type_prefix",
                "application/at+jwt",
                "The long form is not used in this contract.",
            ),
            ("typ_with_space", "at+jwt ", "A space at the end."),
            ("typ_empty", "", "An empty typ."),
        ] {
            let token = self.mint_header(header().text("typ", typ).json());
            self.refuse(name, MALFORMED, "H2", "header_typ", token, why);
        }
        let id_token = format!(
            r#"{{"iss":"{ISSUER}","aud":"web","sub":"{PERSON}","jti":"{JTI}","tenant_id":"{TENANT}","nonce":"n","auth_time":{},"iat":{},"exp":{},"token_use":"id"}}"#,
            now - 10,
            now - 10,
            now + 900
        );
        let token = sign(
            Fields::header("id-1").text("typ", "JWT").json(),
            id_token,
            &self.keys.id,
        );
        self.refuse(
            "id_token",
            MISPLACED,
            "H2",
            "header_typ",
            token,
            "A real ID token sent to an API.",
        );
        let token = sign(
            header().text("typ", "mfa-enroll+jwt").json(),
            Fields::person(now)
                .text("token_use", "mfa_enrollment")
                .json(),
            &self.keys.access_1,
        );
        self.refuse(
            "token_of_another_typ",
            MISPLACED,
            "H2",
            "header_typ",
            token,
            "A token for enrolling a second factor, signed with the same key.",
        );

        let good = self.mint(&Fields::person(now));
        let signature = good.rsplit('.').next().expect("three parts").to_owned();
        for (name, alg) in [("alg_none", "none"), ("alg_none_in_mixed_case", "nOnE")] {
            let token = format!(
                "{}.{}.{signature}",
                b64(header().text("alg", alg).json()),
                b64(&payload)
            );
            self.refuse(
                name,
                FORGED,
                "H3",
                "header_alg",
                token,
                "The token claims that it needs no signature.",
            );
        }
        self.refuse(
            "alg_none_without_signature",
            FORGED,
            "T2",
            "token_format",
            format!(
                "{}.{}.",
                b64(header().text("alg", "none").json()),
                b64(&payload)
            ),
            "The usual form of an unsigned token has an empty third part.",
        );
        let input = format!(
            "{}.{}",
            b64(header().text("alg", "HS256").json()),
            b64(&payload)
        );
        let mac = hmac_sha256(
            self.keys.access_1.verifying_key().as_bytes(),
            input.as_bytes(),
        );
        self.refuse(
            "alg_hs256_with_public_key",
            FORGED,
            "H3",
            "header_alg",
            format!("{input}.{}", b64(mac)),
            "A stranger uses our public key as a shared secret.",
        );
        for (name, alg) in [
            ("alg_in_lowercase", "eddsa"),
            ("alg_ed448", "Ed448"),
            ("alg_es256", "ES256"),
            ("alg_mldsa87", "ML-DSA-87"),
            ("alg_empty", ""),
        ] {
            let token = self.mint_header(header().text("alg", alg).json());
            self.refuse(
                name,
                MALFORMED,
                "H3",
                "header_alg",
                token,
                "Only EdDSA, Ed25519, ML-DSA-44 and ML-DSA-65 are allowed.",
            );
        }

        let long = "k".repeat(65);
        for (name, kid, why) in [
            ("kid_empty", "", "At least one character."),
            ("kid_too_long", long.as_str(), "65 characters."),
            (
                "kid_with_slash",
                "../access-1",
                "A slash is not allowed: some programs use kid as a file name.",
            ),
            ("kid_with_space", "access 1", "A space is not allowed."),
            (
                "kid_with_newline",
                "access-1\n",
                "In some languages $ in a regular expression also matches before a newline.",
            ),
            (
                "kid_not_ascii",
                include_str!("../testdata/ru/key-id.txt"),
                "Only ASCII.",
            ),
        ] {
            let token = self.mint_header(Fields::header(kid).json());
            self.refuse(name, MALFORMED, "H4", "header_kid", token, why);
        }
    }

    fn signature(&mut self) {
        let now = self.now;
        let keys = Keys::new();
        let payload = Fields::person(now).json();
        let by = |kid: &str, key| sign(Fields::header(kid).json(), &payload, key);
        let longest_kid = "k".repeat(64);
        for (name, class, token, why) in [
            (
                "unknown_key",
                FORGED,
                by("nope", &keys.stranger),
                "A stranger invents a key id.",
            ),
            (
                "longest_kid",
                FORGED,
                by(&longest_kid, &keys.stranger),
                "A kid of 64 characters is well formed, but unknown.",
            ),
            (
                "kid_in_capitals",
                FORGED,
                by("ACCESS-1", &keys.access_1),
                "Letter case matters.",
            ),
            (
                "access_token_signed_by_id_key",
                MISPLACED,
                by("id-1", &keys.id),
                "Signed with the ID token key. The verifier was given only access token keys and does not know it.",
            ),
        ] {
            self.refuse(name, class, "K1", "key_unknown", token, why);
        }

        let mut point = [0u8; 32];
        point[0] = 1;
        let mut forged = [0u8; 64];
        forged[..32].copy_from_slice(&point);
        let weak = format!(
            "{}.{}.{}",
            b64(Fields::header("weak-1").json()),
            b64(&payload),
            b64(forged)
        );
        self.refuse(
            "forged_for_weak_key",
            FORGED,
            "K1",
            "key_unknown",
            weak,
            "This signature fits any message under a key of small order. Such a key never gets into the key set, see rule S5.",
        );

        let good = by("access-1", &keys.access_1);
        let (input, signature) = good.rsplit_once('.').expect("three parts");
        let bytes = unb64(signature);
        let mut changed = bytes.clone();
        changed[0] ^= 1;
        let other = self.mint(&Fields::person(now).text("sub", "someone-else"));
        let other_input = other.rsplit_once('.').expect("three parts").0;
        for (name, class, token, why) in [
            (
                "signed_by_stranger",
                FORGED,
                by("access-1", &keys.stranger),
                "A stranger uses the id of our key.",
            ),
            (
                "signed_by_id_key_under_access_kid",
                MISPLACED,
                by("access-1", &keys.id),
                "Signed with the ID token key under the id of an access token key.",
            ),
            (
                "signed_by_other_access_key",
                MALFORMED,
                by("access-1", &keys.access_2),
                "The key of another kid.",
            ),
            (
                "signature_of_another_token",
                FORGED,
                format!("{other_input}.{signature}"),
                "The payload was replaced.",
            ),
            (
                "signature_with_changed_bit",
                FORGED,
                format!("{input}.{}", b64(changed)),
                "One bit differs.",
            ),
            (
                "signature_plus_group_order",
                FORGED,
                format!("{input}.{}", b64(add_group_order(&bytes))),
                "Without the check of S, a stranger can write a second form of our signature.",
            ),
            (
                "signature_too_short",
                FORGED,
                format!("{input}.{}", b64(&bytes[..63])),
                "63 bytes.",
            ),
            (
                "signature_too_long",
                FORGED,
                format!("{input}.{}", b64([bytes.as_slice(), &[0]].concat())),
                "65 bytes.",
            ),
            (
                "signature_of_zeros",
                FORGED,
                format!("{input}.{}", b64([0u8; 64])),
                "64 zero bytes.",
            ),
        ] {
            self.refuse(name, class, "K2", "signature", token, why);
        }
        let input = input.to_owned();
        for (n, hex) in SMALL_ORDER.iter().enumerate() {
            let mut r = unhex(hex);
            for label in ["", "_with_sign_bit"] {
                self.refuse(
                    &format!("signature_r_of_small_order_{}{label}", n + 1),
                    MALFORMED,
                    "K2",
                    "signature",
                    sign_with_r(&input, &keys.access_1, &r),
                    "Our key made this with an R of small order. Some libraries accept it.",
                );
                r[31] |= 0x80;
            }
        }

        // Cross-algorithm confusion (header.alg != key algorithm) and ML-DSA signature checks.
        let ml44_good = sign_pqdsa(
            Fields::header_with_alg("ML-DSA-44", "mldsa44-1").json(),
            &payload,
            &keys.mldsa44_1,
        );
        let (ml44_in, ml44_sig_b64) = ml44_good.rsplit_once('.').expect("three parts");
        let ml44_sig = unb64(ml44_sig_b64);
        let mut ml44_flipped = ml44_sig.clone();
        ml44_flipped[0] ^= 1;

        let ml65_good = sign_pqdsa(
            Fields::header_with_alg("ML-DSA-65", "mldsa65-1").json(),
            &payload,
            &keys.mldsa65_1,
        );
        let (ml65_in, ml65_sig_b64) = ml65_good.rsplit_once('.').expect("three parts");
        let ml65_sig = unb64(ml65_sig_b64);
        let mut ml65_flipped = ml65_sig.clone();
        ml65_flipped[0] ^= 1;

        for (name, class, token, why) in [
            (
                "alg_mldsa44_with_ed25519_key",
                MALFORMED,
                sign(
                    Fields::header_with_alg("ML-DSA-44", "access-1").json(),
                    &payload,
                    &keys.access_1,
                ),
                "Header names ML-DSA-44 while kid is an Ed25519 key (algorithm confusion).",
            ),
            (
                "alg_mldsa65_with_ed25519_key",
                MALFORMED,
                sign(
                    Fields::header_with_alg("ML-DSA-65", "access-1").json(),
                    &payload,
                    &keys.access_1,
                ),
                "Header names ML-DSA-65 while kid is an Ed25519 key (algorithm confusion).",
            ),
            (
                "alg_eddsa_with_mldsa44_key",
                MALFORMED,
                sign_pqdsa(
                    Fields::header_with_alg("EdDSA", "mldsa44-1").json(),
                    &payload,
                    &keys.mldsa44_1,
                ),
                "Header names EdDSA while kid is an ML-DSA-44 key (algorithm confusion).",
            ),
            (
                "alg_ed25519_with_mldsa65_key",
                MALFORMED,
                sign_pqdsa(
                    Fields::header_with_alg("Ed25519", "mldsa65-1").json(),
                    &payload,
                    &keys.mldsa65_1,
                ),
                "Header names Ed25519 while kid is an ML-DSA-65 key (algorithm confusion).",
            ),
            (
                "alg_mldsa65_with_mldsa44_key",
                MALFORMED,
                sign_pqdsa(
                    Fields::header_with_alg("ML-DSA-65", "mldsa44-1").json(),
                    &payload,
                    &keys.mldsa44_1,
                ),
                "Header names ML-DSA-65 while kid is an ML-DSA-44 key (parameter set mismatch).",
            ),
            (
                "alg_mldsa44_with_mldsa65_key",
                MALFORMED,
                sign_pqdsa(
                    Fields::header_with_alg("ML-DSA-44", "mldsa65-1").json(),
                    &payload,
                    &keys.mldsa65_1,
                ),
                "Header names ML-DSA-44 while kid is an ML-DSA-65 key (parameter set mismatch).",
            ),
            (
                "mldsa44_signed_by_stranger",
                FORGED,
                sign_pqdsa(
                    Fields::header_with_alg("ML-DSA-44", "mldsa44-1").json(),
                    &payload,
                    &keys.mldsa44_stranger,
                ),
                "A stranger signs with another ML-DSA-44 key under our kid.",
            ),
            (
                "mldsa65_signed_by_stranger",
                FORGED,
                sign_pqdsa(
                    Fields::header_with_alg("ML-DSA-65", "mldsa65-1").json(),
                    &payload,
                    &keys.mldsa65_stranger,
                ),
                "A stranger signs with another ML-DSA-65 key under our kid.",
            ),
            (
                "mldsa44_signature_with_changed_bit",
                FORGED,
                format!("{ml44_in}.{}", b64(ml44_flipped)),
                "One bit differs in an ML-DSA-44 signature.",
            ),
            (
                "mldsa65_signature_with_changed_bit",
                FORGED,
                format!("{ml65_in}.{}", b64(ml65_flipped)),
                "One bit differs in an ML-DSA-65 signature.",
            ),
            (
                "mldsa44_signature_too_short",
                FORGED,
                format!("{ml44_in}.{}", b64(&ml44_sig[..ml44_sig.len() - 1])),
                "2419 bytes instead of 2420.",
            ),
            (
                "mldsa44_signature_too_long",
                FORGED,
                format!("{ml44_in}.{}", b64([ml44_sig.as_slice(), &[0]].concat())),
                "2421 bytes instead of 2420.",
            ),
            (
                "mldsa65_signature_too_short",
                FORGED,
                format!("{ml65_in}.{}", b64(&ml65_sig[..ml65_sig.len() - 1])),
                "3308 bytes instead of 3309.",
            ),
            (
                "mldsa65_signature_too_long",
                FORGED,
                format!("{ml65_in}.{}", b64([ml65_sig.as_slice(), &[0]].concat())),
                "3310 bytes instead of 3309.",
            ),
        ] {
            self.refuse(name, class, "K2", "signature", token, why);
        }
    }

    fn strict_json(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        let deep = |levels: usize| format!("{}{}", "[".repeat(levels), "]".repeat(levels));
        self.accept(
            "deepest_json",
            Some("J4"),
            "default",
            &person.clone().raw("deep", deep(7)),
            "The outer object and seven lists make eight levels.",
        );
        self.accept(
            "largest_integers",
            Some("J6"),
            "default",
            &person
                .clone()
                .raw("membership_ver", MAX_INTEGER.to_string())
                .raw("negative", (-MAX_INTEGER).to_string()),
            "The largest number that every language reads exactly, and a negative one in an unknown field.",
        );
        self.accept(
            "escapes_in_shortest_form",
            Some("J5"),
            "default",
            &person
                .clone()
                .raw("text", "\"\\\"\\\\\\b\\t\\n\\f\\r\\u0000\\u001f/\u{7f}\""),
            "The only escapes a compact serializer writes.",
        );

        let end = |extra: &str| person.json_plus(extra);
        let whole = person.json();
        let mut bom = vec![0xef, 0xbb, 0xbf];
        bom.extend_from_slice(whole.as_bytes());
        for (name, payload, why) in [
            (
                "json_broken",
                whole[..whole.len() - 1].into(),
                "The last brace is missing.",
            ),
            (
                "json_with_text_after_it",
                format!("{whole}{{}}").into(),
                "A second object after the first.",
            ),
            ("json_trailing_comma", end(","), "Some parsers allow it."),
            ("json_comment", end("/**/"), "Some parsers allow it."),
            (
                "json_nan",
                end(r#","x":NaN"#),
                "Python writes this. It is not JSON.",
            ),
            (
                "json_control_character",
                end(",\"x\":\"\n\""),
                "A raw newline inside a string.",
            ),
            (
                "json_broken_utf8",
                person.json_plus(b",\"x\":\"\xff\""),
                "Must be refused, not replaced with U+FFFD.",
            ),
            (
                "json_overlong_utf8",
                person.json_plus(b",\"x\":\"\xc0\xaf\""),
                "A slash in two bytes instead of one.",
            ),
            (
                "json_byte_order_mark",
                bom,
                "Some decoders remove it silently.",
            ),
            (
                "json_half_surrogate",
                end(r#","x":"\ud800""#),
                "Not valid Unicode, although some parsers accept it.",
            ),
        ] {
            let token = self.mint_payload(payload);
            self.refuse(name, MALFORMED, "J1", "payload_json", token, why);
        }
        for (name, payload) in [
            ("payload_is_list", "[]"),
            ("payload_is_null", "null"),
            ("payload_is_string", r#""{}""#),
        ] {
            let token = self.mint_payload(payload);
            self.refuse(
                name,
                MALFORMED,
                "J2",
                "payload_json",
                token,
                "The payload must be an object.",
            );
        }
        for (name, extra, why) in [
            (
                "same_name_twice",
                format!(r#","tenant_id":"{OTHER_TENANT}""#),
                "Two organizations in one token.",
            ),
            (
                "same_name_twice_same_value",
                format!(r#","tenant_id":"{TENANT}""#),
                "Equal values do not help.",
            ),
            (
                "same_name_twice_escaped",
                format!(r#","tenant\u005fid":"{OTHER_TENANT}""#),
                "The second name is written with an escape.",
            ),
            (
                "same_name_twice_nested",
                r#","x":{"a":1,"a":2}"#.to_owned(),
                "Inside an unknown field.",
            ),
            (
                "same_name_twice_in_list",
                r#","x":[{"a":1,"b":2,"a":1}]"#.to_owned(),
                "Inside a list in an unknown field.",
            ),
        ] {
            let token = self.mint_payload(end(&extra));
            self.refuse(name, MALFORMED, "J3", "payload_json", token, why);
        }
        for (name, levels, why) in [
            ("json_too_deep", 8, "Nine levels."),
            (
                "json_very_deep",
                2500,
                "A recursive parser may run out of stack here.",
            ),
        ] {
            let token = self.mint_payload(end(&format!(r#","deep":{}"#, deep(levels))));
            self.refuse(name, MALFORMED, "J4", "payload_json", token, why);
        }
        for (name, payload, why) in [
            (
                "json_space_after_colon",
                end(r#","x": 1"#),
                "Python writes this by default.",
            ),
            (
                "json_space_before",
                format!(" {whole}").into(),
                "A space before the object.",
            ),
            (
                "json_newline_after",
                format!("{whole}\n").into(),
                "A newline after the object.",
            ),
            (
                "json_escaped_slash",
                end(r#","x":"\/""#),
                "PHP writes this by default.",
            ),
            (
                "json_escaped_letter",
                end(r#","x":"\u0061""#),
                "The letter a does not need an escape.",
            ),
            (
                "json_escaped_unicode",
                end(r#","x":"\u00e9""#),
                "Python writes this by default.",
            ),
            (
                "json_escaped_emoji",
                end(r#","x":"\ud83d\udd11""#),
                "A full surrogate pair, but it does not need an escape.",
            ),
            (
                "json_long_escape",
                end(r#","x":"\u000a""#),
                "A newline has the short form \\n.",
            ),
            (
                "json_escape_in_capitals",
                end(r#","x":"\u001F""#),
                "The digits must be lowercase.",
            ),
            (
                "json_escaped_name",
                end(r#","\u0078":1"#),
                "Names follow the same rule as other strings.",
            ),
        ] {
            let token = self.mint_payload(payload);
            self.refuse(name, MALFORMED, "J5", "payload_json", token, why);
        }
        for (name, number, why) in [
            ("number_with_fraction", "1.5", "Not an integer."),
            (
                "number_with_zero_fraction",
                "1.0",
                "Some languages read it as an integer, some do not.",
            ),
            (
                "number_with_exponent",
                "1e3",
                "Some languages read it as an integer, some do not.",
            ),
            (
                "number_negative_zero",
                "-0",
                "Some languages keep the sign.",
            ),
            (
                "number_too_large",
                "9007199254740992",
                "2^53 is where doubles start to skip integers.",
            ),
            (
                "number_too_small",
                "-9007199254740992",
                "The same below zero.",
            ),
            ("number_enormous", "1e400", "Infinity in some languages."),
            (
                "number_of_many_digits",
                "100000000000000000000000000000000",
                "More than 64 bits.",
            ),
        ] {
            let token = self.mint_payload(end(&format!(r#","x":{number}"#)));
            self.refuse(name, MALFORMED, "J6", "payload_json", token, why);
        }
        let token = self.mint(&person.clone().raw("exp", format!("{}.0", now + 900)));
        self.refuse(
            "exp_with_fraction",
            MALFORMED,
            "J6",
            "payload_json",
            token,
            "The same rule for a known field.",
        );

        for (name, header, rule, why) in [
            ("header_broken", r#"{"alg":"EdDSA""#, "J1", "Not JSON."),
            (
                "header_is_list",
                r#"["EdDSA","at+jwt","access-1"]"#,
                "J2",
                "The header must be an object.",
            ),
            (
                "header_same_name_twice",
                r#"{"alg":"none","alg":"EdDSA","typ":"at+jwt","kid":"access-1"}"#,
                "J3",
                "Parsers disagree on which alg counts.",
            ),
            (
                "header_too_deep",
                r#"{"alg":[[[[[[[[1]]]]]]]],"typ":"at+jwt","kid":"access-1"}"#,
                "J4",
                "Nine levels.",
            ),
            (
                "header_with_spaces",
                r#"{"alg": "EdDSA", "typ": "at+jwt", "kid": "access-1"}"#,
                "J5",
                "The header is compact too.",
            ),
            (
                "header_number_with_fraction",
                r#"{"alg":"EdDSA","typ":"at+jwt","kid":1.5}"#,
                "J6",
                "Strict JSON is checked before the types of the fields.",
            ),
        ] {
            let token = self.mint_header(header);
            self.refuse(name, MALFORMED, rule, "header_json", token, why);
        }
    }

    /// Fields that every kind of principal must have.
    fn claims(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        for (name, rule) in [
            ("iss", "C1"),
            ("aud", "C2"),
            ("token_use", "C3"),
            ("principal_kind", "C4"),
            ("client_id", "C5"),
            ("jti", "C5"),
            ("sub", "C5"),
            ("tenant_id", "C7"),
            ("iat", "C14"),
            ("nbf", "C14"),
            ("exp", "C14"),
        ] {
            self.refuse_fields(
                &format!("without_{name}"),
                rule,
                &format!("{name}_missing"),
                &person.clone().without(name),
                "A required field is absent.",
            );
        }
        let token = self.mint_payload("{}");
        self.refuse(
            "empty_object",
            MALFORMED,
            "C1",
            "iss_missing",
            token,
            "The first missing field is reported.",
        );
        self.refuse_fields(
            "sid_only_in_prototype",
            "C9",
            "sid_missing",
            &person
                .clone()
                .without("sid")
                .raw("__proto__", r#"{"sid":"session-1"}"#),
            "In JavaScript a careless copy of the fields would find sid in the prototype.",
        );
        let old = Fields::person(now);
        let old = [
            "token_use",
            "principal_kind",
            "tenant_id",
            "place_id",
            "membership_ver",
            "auth_time",
            "amr",
        ]
        .into_iter()
        .fold(old, Fields::without);
        self.refuse_fields(
            "token_of_contract_version_1",
            "C3",
            "token_use_missing",
            &old.text("tenant", TENANT),
            "The format of auth-ffi 0.1.",
        );

        for (label, field, rule, wrong, why) in [
            (
                "wrong_issuer",
                "iss",
                "C1",
                "https://other.example.test",
                "A token of another issuer.",
            ),
            (
                "issuer_with_slash",
                "iss",
                "C1",
                "https://issuer.example.test/",
                "A similar URL is not the same issuer.",
            ),
            (
                "wrong_audience",
                "aud",
                "C2",
                "https://other.example.test",
                "A token for another API.",
            ),
            (
                "audience_in_capitals",
                "aud",
                "C2",
                "https://API.example.test",
                "URLs are compared as text.",
            ),
            (
                "token_use_id",
                "token_use",
                "C3",
                "id",
                "The purpose of an ID token.",
            ),
            (
                "token_use_mfa_enrollment",
                "token_use",
                "C3",
                "mfa_enrollment",
                "The purpose of another internal token.",
            ),
        ] {
            let token = self.mint(&person.clone().text(field, wrong));
            self.refuse(
                label,
                MISPLACED,
                rule,
                &format!("{field}_mismatch"),
                token,
                why,
            );
        }
        for kind in ["guest", "kiosk", "agent", "api_key", "Interactive", ""] {
            let label = if kind.is_empty() { "empty" } else { kind };
            let token = self.mint(&person.clone().text("principal_kind", kind));
            self.refuse(
                &format!(
                    "principal_kind_is_{}",
                    label.replace("Interactive", "in_capitals")
                ),
                MISPLACED,
                "C4",
                "principal_kind_unknown",
                token,
                "An unknown or removed kind is refused, not treated as a person.",
            );
        }
        for (name, rule) in [
            ("iss", "C1"),
            ("aud", "C2"),
            ("token_use", "C3"),
            ("principal_kind", "C4"),
        ] {
            let good = person.get(name).expect("a person has it").to_owned();
            for (label, json) in [
                ("null", "null".to_owned()),
                ("number", "1".to_owned()),
                ("list", format!("[{good}]")),
            ] {
                self.refuse_fields(
                    &format!("{name}_is_{label}"),
                    rule,
                    &format!("{name}_invalid"),
                    &person.clone().raw(name, json),
                    "The field must be a string.",
                );
            }
        }
        self.refuse_fields(
            "aud_is_list_of_two",
            "C2",
            "aud_invalid",
            &person.clone().raw(
                "aud",
                format!(r#"["{AUDIENCE}","https://other.example.test"]"#),
            ),
            "One token is for one audience.",
        );
    }

    /// Fields that depend on the kind of principal.
    fn claims_by_kind(&mut self) {
        let now = self.now;
        let person = || Fields::person(now);
        let service = || Fields::service(now);
        for (kind, fields, name, rule) in [
            ("person", person(), "place_id", "C8"),
            ("person", person(), "sid", "C9"),
            ("person", person(), "membership_ver", "C10"),
            ("service", service(), "scopes", "C11"),
            ("person", person(), "auth_time", "C13"),
        ] {
            self.refuse_fields(
                &format!("{kind}_without_{name}"),
                rule,
                &format!("{name}_missing"),
                &fields.without(name),
                "This kind of principal must have the field.",
            );
        }
        for (name, value) in [("sid", r#""session-1""#), ("null_sid", "null")] {
            self.refuse_fields(
                &format!("service_with_{name}"),
                "C9",
                "sid_forbidden",
                &service().raw("sid", value),
                "A service has no session. The field must be absent.",
            );
        }
        for (name, fields, why) in [
            (
                "service_sub_of_another_client",
                service().text("sub", "service:other"),
                "sub names another client_id.",
            ),
            (
                "service_sub_without_prefix",
                service().text("sub", "worker"),
                "The prefix is missing.",
            ),
            (
                "service_sub_in_capitals",
                service().text("sub", "SERVICE:worker"),
                "Letter case matters.",
            ),
            (
                "service_sub_longer",
                service().text("sub", "service:worker2"),
                "sub starts with the right text but goes on.",
            ),
            (
                "person_sub_of_service",
                person().text("sub", "service:web"),
                "A person with the name of a service.",
            ),
        ] {
            self.refuse_fields(name, "C6", "sub_kind_mismatch", &fields, why);
        }
        // Optional for this kind, but still checked when present.
        for (kind, fields, name, rule, json) in [
            ("service", service(), "place_id", "C8", "null"),
            ("service", service(), "membership_ver", "C10", r#""1""#),
            ("service", service(), "auth_time", "C13", "null"),
            ("service", service(), "amr", "C12", "null"),
            ("service", service(), "cnf", "C15", "{}"),
        ] {
            self.refuse_fields(
                &format!("{kind}_with_wrong_{name}"),
                rule,
                &format!("{name}_invalid"),
                &fields.raw(name, json),
                "The field is optional for this kind, but its type is still checked.",
            );
        }
    }

    /// Wrong types and forms of single values.
    fn values(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        for (field, rule) in [
            ("client_id", "C5"),
            ("jti", "C5"),
            ("sub", "C5"),
            ("sid", "C9"),
        ] {
            for (label, json, why) in [
                ("empty", r#""""#, "At least one character."),
                ("null", "null", "null is not the same as absent."),
                ("number", "42", "The field must be a string."),
                ("space", r#"" ""#, "Only a space."),
                ("space_first", r#"" a""#, "A space at the start."),
                ("space_last", r#""a ""#, "A space at the end."),
                (
                    "newline",
                    r#""a\nb""#,
                    "A control character could forge a line in a log.",
                ),
                (
                    "nul",
                    r#""a\u0000""#,
                    "A NUL would cut the string short in C.",
                ),
                ("del", "\"a\u{7f}\"", "U+007F is a control character too."),
            ] {
                self.refuse_fields(
                    &format!("{field}_is_{label}"),
                    rule,
                    &format!("{field}_invalid"),
                    &person.clone().raw(field, json),
                    why,
                );
            }
        }
        for (field, rule, good) in [("tenant_id", "C7", TENANT), ("place_id", "C8", PLACE)] {
            for (label, value, why) in [
                ("empty", String::new(), "Not a UUID."),
                ("text", "main".to_owned(), "Not a UUID."),
                (
                    "in_capitals",
                    good.to_uppercase(),
                    "Only lowercase, so that equal ids are equal strings.",
                ),
                (
                    "without_hyphens",
                    good.replace('-', ""),
                    "Some parsers accept this form.",
                ),
                (
                    "in_braces",
                    format!("{{{good}}}"),
                    "Some parsers accept this form.",
                ),
                (
                    "as_urn",
                    format!("urn:uuid:{good}"),
                    "Some parsers accept this form.",
                ),
                (
                    "with_newline",
                    format!("{good}\n"),
                    "In some languages $ in a regular expression also matches before a newline.",
                ),
                ("with_extra_digit", format!("{good}0"), "37 characters."),
                (
                    "without_last_digit",
                    good[..35].to_owned(),
                    "35 characters.",
                ),
                (
                    "with_wrong_letter",
                    good.replace("4c0a", "4g0a").replace("4d29", "4g29"),
                    "g is not a hexadecimal digit.",
                ),
                (
                    "with_moved_hyphen",
                    format!("{}-{}{}", &good[..7], &good[7..8], &good[9..]),
                    "36 characters, but a hyphen in the wrong place.",
                ),
            ] {
                self.refuse_fields(
                    &format!("{field}_{label}"),
                    rule,
                    &format!("{field}_invalid"),
                    &person.clone().text(field, &value),
                    why,
                );
            }
            self.refuse_fields(
                &format!("{field}_is_null"),
                rule,
                &format!("{field}_invalid"),
                &person.clone().raw(field, "null"),
                "null is not the same as absent.",
            );
        }
        for (field, rule) in [
            ("membership_ver", "C10"),
            ("auth_time", "C13"),
            ("iat", "C14"),
            ("nbf", "C14"),
            ("exp", "C14"),
        ] {
            let good = person.get(field).expect("a person has it").to_owned();
            for (label, json) in [
                ("text", format!("\"{good}\"")),
                ("null", "null".to_owned()),
                ("negative", "-1".to_owned()),
                ("true", "true".to_owned()),
            ] {
                self.refuse_fields(
                    &format!("{field}_is_{label}"),
                    rule,
                    &format!("{field}_invalid"),
                    &person.clone().raw(field, json),
                    "The field must be an integer that is not negative.",
                );
            }
        }
        self.lists();
        self.cnf();
    }

    fn cnf(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        let zero_tail = [0u8; 32];
        let loose_jkt = loosen(&b64(zero_tail));
        let short_jkt = b64([1u8; 31]);
        let long_jkt = b64([1u8; 33]);
        let plain_b64 = CNF_JKT.replace('-', "+").replace('_', "/");
        for (label, json, why) in [
            ("is_null", "null".to_owned(), "null is not the same as absent."),
            ("is_string", quote(CNF_JKT), "cnf must be an object."),
            ("is_list", format!("[{}]", quote(CNF_JKT)), "cnf must be an object."),
            ("is_empty_object", "{}".to_owned(), "jkt is required inside cnf."),
            (
                "without_jkt",
                format!(r#"{{"x5t#S256":{}}}"#, quote(CNF_JKT)),
                "Only jkt is accepted inside cnf.",
            ),
            (
                "with_unknown_field",
                format!(r#"{{"jkt":{},"x5t#S256":{}}}"#, quote(CNF_JKT), quote(CNF_JKT)),
                "Unknown fields inside cnf are refused.",
            ),
            ("jkt_is_null", r#"{"jkt":null}"#.to_owned(), "jkt must be a string."),
            ("jkt_is_number", r#"{"jkt":1}"#.to_owned(), "jkt must be a string."),
            ("jkt_is_empty", r#"{"jkt":""}"#.to_owned(), "jkt must decode to 32 bytes."),
            (
                "jkt_too_short",
                format!(r#"{{"jkt":{}}}"#, quote(&short_jkt)),
                "31 bytes instead of 32.",
            ),
            (
                "jkt_too_long",
                format!(r#"{{"jkt":{}}}"#, quote(&long_jkt)),
                "33 bytes instead of 32.",
            ),
            (
                "jkt_with_padding",
                format!(r#"{{"jkt":{}}}"#, quote(&format!("{CNF_JKT}="))),
                "Padding is not used.",
            ),
            (
                "jkt_with_loose_bits",
                format!(r#"{{"jkt":{}}}"#, quote(&loose_jkt)),
                "Unused bits of the last character are set.",
            ),
            (
                "jkt_plain_base64",
                format!(r#"{{"jkt":{}}}"#, quote(&plain_b64)),
                "Uses + or / instead of base64url.",
            ),
        ] {
            self.refuse_fields(
                &format!("cnf_{label}"),
                "C15",
                "cnf_invalid",
                &person.clone().raw("cnf", json),
                why,
            );
        }
    }

    fn lists(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        let scopes = |count: usize| {
            let items: Vec<String> = (0..count).map(|n| quote(&format!("s{n}"))).collect();
            format!("[{}]", items.join(","))
        };
        self.accept(
            "most_scopes",
            Some("C11"),
            "default",
            &person.clone().raw("scopes", scopes(64)),
            "64 scopes.",
        );
        self.accept(
            "scopes_repeated",
            Some("C11"),
            "default",
            &person.clone().raw("scopes", r#"["a","b","a","!#[]~"]"#),
            "Repeated scopes are not an error, and the list is returned as it is.",
        );
        for (label, json, why) in [
            ("null", "null".to_owned(), "null is not the same as absent."),
            (
                "text",
                r#""read write""#.to_owned(),
                "The form of the scope field from RFC 9068.",
            ),
            ("object", r#"{"read":true}"#.to_owned(), "Not a list."),
            (
                "of_numbers",
                "[1]".to_owned(),
                "Every item must be a string.",
            ),
            (
                "with_empty_item",
                r#"["read",""]"#.to_owned(),
                "An empty scope.",
            ),
            (
                "with_space",
                r#"["read write"]"#.to_owned(),
                "Two scopes in one string.",
            ),
            (
                "with_quote",
                r#"["a\"b"]"#.to_owned(),
                "RFC 6749 does not allow a quotation mark.",
            ),
            (
                "with_backslash",
                r#"["a\\b"]"#.to_owned(),
                "RFC 6749 does not allow a backslash.",
            ),
            (
                "with_newline",
                r#"["read\n"]"#.to_owned(),
                "A control character.",
            ),
            (
                "with_del",
                "[\"read\u{7f}\"]".to_owned(),
                "U+007F is a control character.",
            ),
            (
                "not_ascii",
                include_str!("../testdata/ru/scopes.json").to_owned(),
                "Only ASCII.",
            ),
            ("too_many", scopes(65), "65 scopes."),
        ] {
            self.refuse_fields(
                &format!("scopes_{label}"),
                "C11",
                "scopes_invalid",
                &person.clone().raw("scopes", json),
                why,
            );
        }
        for (label, json, why) in [
            ("null", "null", "null is not the same as absent."),
            ("text", r#""pwd""#, "Not a list."),
            ("of_numbers", "[1]", "Every item must be a string."),
            ("with_empty_item", r#"["pwd",""]"#, "An empty item."),
            (
                "with_control_character",
                r#"["pwd\n"]"#,
                "The items are identifiers.",
            ),
        ] {
            self.refuse_fields(
                &format!("amr_{label}"),
                "C12",
                "amr_invalid",
                &person.clone().raw("amr", json),
                why,
            );
        }
    }

    fn time(&mut self) {
        let now = self.now;
        let live = self.live;
        let edge = |exact: i64, distant: i64| if live { distant } else { exact };
        // Offsets from `now`. The clock tolerance is 30 seconds, except in `no_tolerance`.
        let at = |iat: i64, nbf: i64, exp: i64| {
            Fields::person(now)
                .raw("auth_time", (now - 5000).to_string())
                .raw("iat", (now + iat).to_string())
                .raw("nbf", (now + nbf).to_string())
                .raw("exp", (now + exp).to_string())
        };
        for (name, rule, policy, fields, why) in [
            (
                "longest_lifetime",
                "D2",
                "default",
                at(-10, -10, 3590),
                "Exactly one hour.",
            ),
            (
                "shortest_lifetime",
                "D1",
                "default",
                at(edge(0, 30), edge(0, 30), edge(1, 31)),
                "One second.",
            ),
            (
                "lifetime_at_policy_limit",
                "D2",
                "short_lifetime",
                at(-10, 5, 290),
                "Exactly 300 seconds from iat.",
            ),
            (
                "iat_at_tolerance",
                "D3",
                "default",
                at(30, 30, 900),
                "The clock of the issuer is 30 seconds ahead.",
            ),
            (
                "nbf_at_tolerance",
                "D4",
                "default",
                at(-10, 30, 900),
                "Valid in 30 seconds.",
            ),
            (
                "exp_at_tolerance",
                "D5",
                "default",
                at(-600, -600, edge(-29, 60)),
                "Expired 29 seconds ago.",
            ),
            (
                "nbf_is_now",
                "D4",
                "no_tolerance",
                at(0, 0, 900),
                "The first valid second.",
            ),
            (
                "exp_is_next_second",
                "D5",
                "no_tolerance",
                at(-600, -600, edge(1, 600)),
                "The last valid second.",
            ),
        ] {
            self.accept(name, Some(rule), policy, &fields, why);
        }
        self.accept(
            "auth_time_at_tolerance",
            Some("D6"),
            "default",
            &at(-10, -10, 900).raw("auth_time", (now + 30).to_string()),
            "Later than iat, but within the tolerance: two servers may have different clocks.",
        );
        for (name, class, rule, reason, policy, fields, why) in [
            (
                "nbf_before_iat",
                MALFORMED,
                "D1",
                "time_order",
                "default",
                at(-10, -11, 900),
                "Valid before it was issued.",
            ),
            (
                "exp_equals_nbf",
                MALFORMED,
                "D1",
                "time_order",
                "default",
                at(-10, 5, 5),
                "Never valid.",
            ),
            (
                "exp_before_nbf",
                MALFORMED,
                "D1",
                "time_order",
                "default",
                at(-10, 20, 5),
                "Never valid.",
            ),
            (
                "iat_far_after_nbf",
                MALFORMED,
                "D1",
                "time_order",
                "default",
                at(5000, -10, 900),
                "Issued after it became valid.",
            ),
            (
                "lifetime_one_second_too_long",
                MALFORMED,
                "D2",
                "lifetime",
                "default",
                at(-10, -10, 3591),
                "One hour and one second.",
            ),
            (
                "lifetime_of_one_day",
                MALFORMED,
                "D2",
                "lifetime",
                "default",
                at(-10, -10, 86_390),
                "One day.",
            ),
            (
                "lifetime_counted_from_iat",
                MALFORMED,
                "D2",
                "lifetime",
                "default",
                at(-3000, -10, 900),
                "Short from nbf, but 3900 seconds from iat.",
            ),
            (
                "lifetime_over_policy_limit",
                MALFORMED,
                "D2",
                "lifetime",
                "short_lifetime",
                at(-10, 5, 291),
                "301 seconds, the policy allows 300.",
            ),
            (
                "iat_beyond_tolerance",
                MALFORMED,
                "D3",
                "iat_in_future",
                "default",
                at(edge(31, 600), edge(31, 600), 900),
                "Issued 31 seconds from now.",
            ),
            (
                "not_valid_yet",
                MISPLACED,
                "D4",
                "nbf_in_future",
                "default",
                at(-10, 500, 900),
                "Valid in 500 seconds.",
            ),
            (
                "nbf_beyond_tolerance",
                MISPLACED,
                "D4",
                "nbf_in_future",
                "default",
                at(-10, edge(31, 600), 900),
                "Valid in 31 seconds.",
            ),
            (
                "nbf_is_next_second",
                MISPLACED,
                "D4",
                "nbf_in_future",
                "no_tolerance",
                at(0, edge(1, 600), 900),
                "Valid in one second, no tolerance.",
            ),
            (
                "expired",
                MISPLACED,
                "D5",
                "expired",
                "default",
                at(-2000, -2000, -1000),
                "Expired 1000 seconds ago.",
            ),
            (
                "expired_at_tolerance",
                MISPLACED,
                "D5",
                "expired",
                "default",
                at(-600, -600, -30),
                "Expired exactly 30 seconds ago.",
            ),
            (
                "exp_is_now",
                MISPLACED,
                "D5",
                "expired",
                "no_tolerance",
                at(-600, -600, 0),
                "exp is the first second when the token is not valid.",
            ),
        ] {
            let token = self.mint(&fields);
            self.push(name, class, Some(rule), policy, why, token)
                .reason = Some(reason.to_owned());
        }
        self.refuse_fields(
            "auth_time_beyond_tolerance",
            "D6",
            "auth_time_in_future",
            &at(-10, -10, 900).raw("auth_time", (now + edge(31, 600)).to_string()),
            "Signed in 31 seconds from now.",
        );
        self.refuse_fields(
            "service_auth_time_in_future",
            "D6",
            "auth_time_in_future",
            &Fields::service(now).raw("auth_time", (now + 500).to_string()),
            "Optional for a service, but still checked.",
        );
        self.refuse_fields(
            "times_at_integer_limit",
            "D2",
            "lifetime",
            &at(-10, -10, 900).raw("exp", MAX_INTEGER.to_string()),
            "The arithmetic must not overflow.",
        );
    }

    fn policy(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        let service = Fields::service(now);
        for (name, rule, policy, fields, why) in [
            (
                "person_where_only_people",
                "P1",
                "people_only",
                person.clone(),
                "The policy allows people.",
            ),
            (
                "service_where_only_services",
                "P1",
                "services_only",
                service.clone(),
                "The policy allows services.",
            ),
            (
                "right_tenant",
                "P2",
                "one_tenant",
                person.clone(),
                "The organization that the policy requires.",
            ),
            (
                "right_place",
                "P3",
                "one_place",
                person.clone(),
                "The place that the policy requires.",
            ),
            (
                "service_at_right_place",
                "P3",
                "one_place",
                service.clone().text("place_id", PLACE),
                "A service bound to this place.",
            ),
        ] {
            self.accept(name, Some(rule), policy, &fields, why);
        }
        for (name, rule, reason, policy, fields, why) in [
            (
                "service_where_only_people",
                "P1",
                "principal_kind_not_allowed",
                "people_only",
                service.clone(),
                "The policy allows only people.",
            ),
            (
                "person_where_only_services",
                "P1",
                "principal_kind_not_allowed",
                "services_only",
                person.clone(),
                "The policy allows only services.",
            ),
            (
                "wrong_tenant",
                "P2",
                "tenant_id_mismatch",
                "one_tenant",
                person.clone().text("tenant_id", OTHER_TENANT),
                "Another organization.",
            ),
            (
                "wrong_place",
                "P3",
                "place_id_mismatch",
                "one_place",
                person.clone().text("place_id", OTHER_PLACE),
                "Another place in the same organization.",
            ),
            (
                "service_without_required_place",
                "P3",
                "place_id_mismatch",
                "one_place",
                service,
                "The token has no place, the policy requires one.",
            ),
        ] {
            let token = self.mint(&fields);
            self.push(name, MISPLACED, Some(rule), policy, why, token)
                .reason = Some(reason.to_owned());
        }
    }

    /// Tokens with two faults: the reason shows which check came first.
    fn order_of_checks(&mut self) {
        let now = self.now;
        let person = Fields::person(now);
        let expired = person
            .clone()
            .raw("iat", (now - 2000).to_string())
            .raw("nbf", (now - 2000).to_string())
            .raw("exp", (now - 1000).to_string());
        let header = Fields::header("access-1");
        let stranger = &self.keys.stranger;
        let cases = [
            (
                "order_typ_before_alg",
                "H2",
                "header_typ",
                sign(
                    header.clone().text("typ", "JWT").text("alg", "none").json(),
                    person.json(),
                    stranger,
                ),
                "Both typ and alg are wrong.",
            ),
            (
                "order_encoding_before_header",
                "T3",
                "token_encoding",
                format!("{}.{}.====", b64("[]"), b64(person.json())),
                "A bad header and a signature that is not base64url.",
            ),
            (
                "order_signature_before_payload",
                "K2",
                "signature",
                sign(header.json(), "not json", stranger),
                "Nothing from the payload is used before the signature is checked.",
            ),
            (
                "order_signature_before_time",
                "K2",
                "signature",
                sign(header.json(), expired.json(), stranger),
                "A forged token is not called expired.",
            ),
            (
                "order_json_before_fields",
                "J5",
                "payload_json",
                self.mint_payload(person.clone().without("iss").json_plus(r#","x": 1"#)),
                "iss is missing and the JSON is not compact.",
            ),
            (
                "order_fields_before_time",
                "C14",
                "exp_missing",
                self.mint(
                    &expired
                        .clone()
                        .without("exp")
                        .raw("iat", (now + 5000).to_string()),
                ),
                "exp is missing and iat is in the future.",
            ),
            (
                "order_iss_before_sid",
                "C1",
                "iss_mismatch",
                self.mint(
                    &person
                        .clone()
                        .text("iss", "https://other.example.test")
                        .without("sid"),
                ),
                "Fields are checked in the order of the table.",
            ),
            (
                "order_lifetime_before_expiry",
                "D2",
                "lifetime",
                self.mint(&expired.clone().raw("iat", (now - 9000).to_string())),
                "Expired, and its lifetime was too long.",
            ),
        ];
        for (name, rule, reason, token, why) in cases {
            self.refuse(name, MALFORMED, rule, reason, token, why);
        }
        let token = self.mint(&expired.text("tenant_id", OTHER_TENANT));
        self.push(
            "order_time_before_policy",
            MISPLACED,
            Some("D5"),
            "one_tenant",
            "Expired, and from another organization.",
            token,
        )
        .reason = Some("expired".to_owned());
    }
}
