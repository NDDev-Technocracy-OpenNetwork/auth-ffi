//! The 0.3.0 client can pass its keys, policy and results to the renamed core.

use nddev_auth_verifier_core::{
    ACCESS_TOKEN_TYP, AccessPolicy, AccessToken, Algorithm, InvalidPolicy, KeySet, MAX_TOKEN_BYTES,
    PrincipalKind, PublicKey, Reason, Refused, SignedToken, verify_access_token, verify_signed,
};
use oxi_auth_verify_core as current;
use serde_json::Value;

#[test]
fn client_030() -> Result<(), Box<dyn std::error::Error>> {
    let vectors: Value = serde_json::from_slice(include_bytes!("../../../vectors/tokens.json"))?;
    let case = vectors["tokens"]
        .as_array()
        .unwrap()
        .iter()
        .find(|case| case["name"] == "person")
        .unwrap();
    let token = case["token"].as_str().unwrap().as_bytes();
    let now = vectors["now"].as_i64().unwrap();
    let keys: current::KeySet = KeySet::from_json(include_bytes!("../../../vectors/jwks.json"))?;
    let policy: Result<current::AccessPolicy, InvalidPolicy> = AccessPolicy::new(
        "https://issuer.example.test",
        "https://api.example.test",
        &[PrincipalKind::Interactive],
    );
    let policy = policy?;
    let caller: AccessToken = verify_access_token(token, &policy, |kid| keys.get(kid), now)?;
    let caller: current::AccessToken = caller;
    assert_eq!(caller.sub, case["claims"]["sub"]);
    assert_eq!(caller.tenant_id, case["claims"]["tenant_id"]);

    assert_eq!(MAX_TOKEN_BYTES, current::MAX_TOKEN_BYTES);
    let signed: SignedToken = verify_signed(token, ACCESS_TOKEN_TYP, |kid| keys.get(kid))?;
    let key: PublicKey = keys.get(signed.kid()).unwrap();
    let algorithm: Algorithm = key.algorithm();
    assert_eq!(algorithm, current::Algorithm::Ed25519);

    let refused: Refused = current::verify_access_token(b"", &policy, |_| None, now).unwrap_err();
    assert_eq!(refused.reason(), Reason::TokenSize);
    Ok(())
}
