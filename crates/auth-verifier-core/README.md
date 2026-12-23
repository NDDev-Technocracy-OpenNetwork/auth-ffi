# oxi-auth-verify-core

Checks Ed25519 and ML-DSA-44 / ML-DSA-65 access tokens and says **who** is calling: which person or service, in which organization and at which place.

It does not say what the caller may do, and it cannot know that a token was revoked. Both are for your application to check.

```rust
let keys = KeySet::from_json(jwks)?;
let policy = AccessPolicy::new(issuer, audience, &[PrincipalKind::Interactive])?;
match verify_access_token(token, &policy, |kid| keys.get(kid), now) {
    Ok(caller) => { /* caller.sub, caller.tenant_id, ... */ }
    Err(refused) => { /* Log it. The sender only learns that the token is not valid. */ }
}
```

- No network and no unsafe code. Keys come from a function, so they can live anywhere and change at any time.
- `verify_signed` is the lower layer. It checks only the form and the signature of a token of any `typ`.
- The rules are in the [access token contract](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md). Test tokens for other languages are in the same repository.
