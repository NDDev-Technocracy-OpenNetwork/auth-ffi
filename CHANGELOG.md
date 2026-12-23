# Changes

## 0.3.0

Contract version 3: post-quantum ML-DSA signatures (RFC 9964), optional DPoP key binding (`cnf.jkt`, RFC 9449), strict TLS 1.3 transport, and removal of unused `guest` and `kiosk` principal kinds.

### What you have to do

1. **Policy: remove `guest` and `kiosk` from `allowed_principal_kinds`.** Only `interactive` and `service` exist. Policies mentioning `guest` or `kiosk` are refused with `INVALID_ARGUMENT`, and tokens with those kinds are refused with `principal_kind_unknown`.
2. **Answer: `schema_version` is 3.** Optional `cnf_jkt` is present when the token carries a valid `cnf.jkt` confirmation claim and omitted otherwise.
3. **JWKS server: require TLS 1.3.** The HTTPS key fetcher refuses TLS 1.2 servers.
4. **C ABI: `nddev_auth_v1_abi_version` is `0x00010002` (1.2).** Added `NDDEV_AUTH_REASON_CNF_INVALID` (`592`, `cnf_invalid`).

### New

- Post-quantum signatures `ML-DSA-44` and `ML-DSA-65` (RFC 9964, FIPS 204) via `kty: "AKP"`, required `alg`, and raw public key bytes in `pub`, alongside `EdDSA` / `Ed25519` (`OKP`) in the same JWKS. Strict matching between `header.alg` and key algorithm prevents algorithm confusion and downgrade.
- Optional DPoP confirmation `cnf.jkt` (RFC 9449, rule `C15`, reason `cnf_invalid`): strict 43-character canonical base64url SHA-256 thumbprint with no unknown fields inside `cnf`, returned as `cnf_jkt` in `AccessToken`, C ABI JSON, and all bindings.
- Dart: a package for servers and tools in [`bindings/dart/`](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/tree/main/bindings/dart), updated for contract version 3 (`schema_version` 3, ABI 1.2, `caller.cnfJkt`).

### Changed

- Signature verification in `nddev-auth-verifier-core` uses `aws-lc-rs` directly for Ed25519, ML-DSA-44 and ML-DSA-65 (with strict RFC 8032 canonical field, curve-point, and small-order checks in pure Rust).
- `PublicKey` now supports multiple algorithms (`Algorithm::Ed25519`, `Algorithm::MlDsa44`, `Algorithm::MlDsa65`) via `PublicKey::from_raw`, `PublicKey::algorithm`, and `PublicKey::as_bytes`.
- `S3` rejects `priv` alongside existing private key fields so RFC 9964 AKP private keys cannot slip into a JWKS.
- The HTTPS JWKS fetcher enforces TLS 1.3 only (`tls12` removed from `rustls` runtime features) with `aws-lc-rs` default hybrid post-quantum key exchange (`X25519MLKEM768`).

### Fixed

- Rule `S1` (#13): unrepresentable and non-finite numbers (`1e400`, `-1e400`, `Infinity`, `-Infinity`, `NaN`) in any JWKS field are explicitly specified and tested as `jwks_json` refusals across all implementations.

## 0.2.0

The token format is now an open contract with test tokens: [`docs/access-token.md`](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/blob/main/docs/access-token.md) and [`vectors/`](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/blob/main/vectors/README.md). The verifier checks all of it. Tokens of the 0.1 format are refused.

### What you have to do

1. **Policy: add `allowed_principal_kinds`.** It is required and has no default. For an application that only serves people: `["interactive"]`.
2. **Policy: replace `required_tenant` with `required_tenant_id`.** It is compared with the field `tenant_id`, which every token has. `required_place_id` is new.
3. **Policy: remove `required_purpose`, `allow_multiple_audiences` and `max_token_bytes`.** The contract fixes the purpose, one audience and 8192 bytes.
4. **Policy: check `jwks_uri`.** It must be the address of the keys for access tokens, not for ID tokens.
5. **Answer: `schema_version` is 2.** `aud` is a string, not a list. `tenant` is now `tenant_id`. `purpose` is gone. New: `token_use`, `principal_kind`, `place_id`, `membership_ver`, `auth_time`, `amr`.
6. **Issuer: issue tokens that follow the contract.** See "Rules for the issuer" there.

A policy with an old setting is refused with `INVALID_ARGUMENT`. No check is dropped silently.

### A program built with the 0.1 header

It still loads the library, because the functions and the file name did not change. `nddev_auth_v1_abi_version` returns `0x00010001` instead of `0x00010000`. Its old policy is refused. With a new policy it works and gets the new answer. This is tested on every platform.

### New

- Reasons for a refusal, for your log: `nddev_auth_v1_verify_with_reason` and `nddev_auth_v1_reason_name`, and in every binding. Never show a reason to the sender of the token.
- The algorithm name `Ed25519` (RFC 9864) is accepted next to `EdDSA`.
- Rust: `verify_access_token` takes keys from a function, so they can live in memory and change at any time. `verify_signed` checks form and signature of a token of any `typ`.
- The verifier crate is attached to the release as a `.crate` file.

### Changed

- Unknown header fields, `null`, repeated names, numbers that are not integers and JSON that is not compact are refused.
- The lifetime is at most one hour, counted from `iat`. It was up to 24 hours by policy.
- A key set may contain keys of other types. They are skipped.
- A public key must be written in the canonical way. A number that is not below 2^255 - 19 is refused.
- `unknown_kid_refresh_cooldown_secs` is 30 by default and at least 30. It was 10 and at least 1.
- After a failed download the library pauses for at least 1, 2, 4, 8, 16 and then 30 seconds. The first pause was half a second, and the random part was the same in every process.
- `KEYSET_UNAVAILABLE` is not a refusal: answer the sender with HTTP 503, not 401.
- An empty or a very long token gives `INVALID_TOKEN`, not `INVALID_ARGUMENT`.
- Rust: the modules `policy`, `jwks`, `verify`, `json_strict` and `error` are gone. The policy of the C ABI is no longer part of the Rust API.
- `vectors/v1` is replaced by `vectors/`.

### Fixed

- While there were no keys or they were old, every token started a new download without a pause. If the issuer was down, a flood of tokens became a flood of requests to it.
