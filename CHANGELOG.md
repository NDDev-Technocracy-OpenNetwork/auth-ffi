# Changes

## 0.4.0

Renamed to **`oxi-auth-verify`** as part of the **oxi** open-source family (`oxi-auth` and `oxi-auth-verify`), shipping unified Contract v3 (`EdDSA`/`Ed25519`, post-quantum `ML-DSA-44`/`ML-DSA-65`, optional DPoP `cnf.jkt`, strict TLS 1.3) verifiers, runnable protected-service examples, and integration guides for **all 9 languages**: Rust, C23, C++23, Go, Python, TypeScript, Dart, R, and Mojo.

### What changed and 0.3.0 compatibility

- **Repository & package rename:**
  - Rust crates: `oxi-auth-verify-core` (`0.4.0`), `oxi-auth-verify` (`0.4.0`, high-level async verifier with strict TLS 1.3 + `X25519MLKEM768` JWKS refresh, `verify_bearer` DPoP rejection, and optional Axum `LocalJwksPrincipal`), and `oxi-auth-ffi` (`0.4.0`, producing `liboxi_auth_verify.so.1` / `liboxi_auth_verify.1.dylib` / `oxi_auth_verify.dll`).
  - C23 / C++23 primary headers: `include/oxi_auth_verify.h` (`OXI_AUTH_VERIFY_*`, `oxi_auth_verify_v1_*`) and `bindings/cpp23/include/oxi_auth_verify.hpp` (`namespace oxi::auth::verify`).
  - Dart package: `oxi_auth_verify` (`0.4.0`) with automatic library discovery via `OXI_AUTH_VERIFY_LIB` (fallback `NDDEV_AUTH_VERIFY_LIB`) and adjacent `liboxi_auth_verify.*` (fallback `libnddev_auth_verify.*`).
  - R package: `oxiauthverify` (`0.4.0`, Apache-2.0) built against `oxi_auth_verify.h` / `liboxi_auth_verify` using `OXI_AUTH_VERIFY_PREFIX` (fallback `NDDEV_AUTH_PREFIX`).
  - Mojo module: `bindings/mojo/oxi_auth_verify.mojo` resolving `OXI_AUTH_VERIFY_LIB` (fallback `NDDEV_AUTH_VERIFY_LIB`) and `liboxi_auth_verify.*`.
  - Pure native verifiers: Go (`github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go`), Python (`oxi-auth-verify` `0.4.0`), and TypeScript (`oxi-auth-verify` `0.4.0` for Bun 1.5+ and Node 24+).
- **Deprecated compatibility surface (planned removal in `1.0.0`):**
  - Rust clients can keep `nddev-auth-verifier-core` and their `nddev_auth_verifier_core` imports when upgrading to `0.4.0`. The deprecated crate re-exports the types and functions of `oxi-auth-verify-core` and will remain available throughout `0.x`. The published `0.3.0` release is unchanged.
  - `liboxi_auth_verify` continues to export all 7 `nddev_auth_v1_*` functions alongside `oxi_auth_verify_v1_*` (14 exported symbols total, ABI 1.2 / `0x00010002`), delegating directly to `oxi_auth_verify_v1_*`.
  - `include/nddev_auth.h` and `bindings/cpp23/include/nddev_auth.hpp` remain shipped alongside `oxi_auth_verify.h` and `oxi_auth_verify.hpp` so 0.3.0 C and C++23 code continues to compile and link without modification.
  - `NDDEV_AUTH_VERIFY_LIB` (Dart, Mojo), `NDDEV_AUTH_PREFIX` (R), `nddev_auth_*` R functions, and `libnddev_auth_verify.*` filename fallbacks remain supported throughout `0.x` and are scheduled for removal in **`1.0.0`**.

### New

- **Rust (`oxi-auth-verify`):** `#![forbid(unsafe_code)]` async `TokenVerifier` with strict TLS 1.3 + `X25519MLKEM768` JWKS refresh, custom CA support (`with_ca_pem` / `with_ca_file`), `verify_bearer` DPoP rejection, optional Axum `LocalJwksPrincipal` extractor, runnable Axum service in `examples/rust/`, and `docs/connect-rust.md`.
- **Go (`bindings/go`):** Pure Go 1.27+ stdlib verifier (zero third-party dependencies, `crypto/mldsa` for ML-DSA-44/65, strict TLS 1.3), runnable service in `examples/go/`, and `docs/connect-go.md`.
- **Python (`bindings/python`):** `oxi-auth-verify` `0.4.0` (Python 3.13+, pure-Python FIPS 204 ML-DSA-44/65 + PyNaCl Ed25519, strict TLS 1.3, wheel + sdist), runnable service in `examples/python/`, and `docs/connect-python.md`.
- **TypeScript (`bindings/typescript`):** `oxi-auth-verify` `0.4.0` (Bun 1.5+ / Node 24+, zero runtime dependencies, Ed25519 + ML-DSA-44/65, strict TLS 1.3, `.tgz` package), runnable service in `examples/typescript/`, and `docs/connect-typescript.md`.
- **C23, C++23, Dart, R, and Mojo examples & guides:** Protected service examples implementing the 6-env contract (`PORT`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_JWKS_URL`, `AUTH_CA_CERT`, `AUTH_ME_URL`), end-to-end TLS 1.3 rotation & revocation tests, release packaging (`oxiauthverify_0.4.0.tar.gz`, `oxi_auth_verify.hpp`, `oxi_auth_verify.mojo`), and `docs/connect-{c23,cpp23,dart,r,mojo}.md`.
- **Open-source governance:** Added `NOTICE`, `SECURITY.md`, and `CONTRIBUTING.md`.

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
- Dart: a package for servers and tools in [`bindings/dart/`](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/tree/main/bindings/dart), updated for contract version 3 (`schema_version` 3, ABI 1.2, `caller.cnfJkt`).

### Changed

- Signature verification in `nddev-auth-verifier-core` uses `aws-lc-rs` directly for Ed25519, ML-DSA-44 and ML-DSA-65 (with strict RFC 8032 canonical field, curve-point, and small-order checks in pure Rust).
- `PublicKey` now supports multiple algorithms (`Algorithm::Ed25519`, `Algorithm::MlDsa44`, `Algorithm::MlDsa65`) via `PublicKey::from_raw`, `PublicKey::algorithm`, and `PublicKey::as_bytes`.
- `S3` rejects `priv` alongside existing private key fields so RFC 9964 AKP private keys cannot slip into a JWKS.
- The HTTPS JWKS fetcher enforces TLS 1.3 only (`tls12` removed from `rustls` runtime features) with `aws-lc-rs` default hybrid post-quantum key exchange (`X25519MLKEM768`).

### Fixed

- Rule `S1` (#13): unrepresentable and non-finite numbers (`1e400`, `-1e400`, `Infinity`, `-Infinity`, `NaN`) in any JWKS field are explicitly specified and tested as `jwks_json` refusals across all implementations.

## 0.2.0

The token format is now an open contract with test tokens: [`docs/access-token.md`](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md) and [`vectors/`](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/vectors/README.md). The verifier checks all of it. Tokens of the 0.1 format are refused.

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
