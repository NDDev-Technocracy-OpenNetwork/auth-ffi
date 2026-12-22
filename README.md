# auth-ffi

Zero-OpenSSL pure-Rust C-ABI Ed25519 (`EdDSA`) `at+jwt` + JWKS verifier for **C23**, **C++23**, **R**, and **Mojo**.

## Design & Security Properties

- **Pure-Rust Verifier Core (`crates/auth-verifier-core`, `#![forbid(unsafe_code)]`):**
  - Strictly enforces the v1 `at+jwt` Ed25519 profile: protected `typ = "at+jwt"`, exact `alg = "EdDSA"`, bounded `kid`, and canonical base64url (no padding) across exact 3 segments.
  - Rejects duplicate JSON keys at every nesting level in headers, payloads, JWKS documents, and policies.
  - Rejects unsupported `crit`, `b64`, `zip`, `enc`, `cty`, header-supplied keys/URLs (`jwk`, `jku`, `x5u`, `x5c`, `x5t`, `x5t#S256`), and OIDC ID-token substitution claims (`nonce`, `at_hash`, `c_hash`).
  - Validates RFC 8037 public `OKP`/`Ed25519` keys only (32-byte `x`, `use = "sig"`, `alg = "EdDSA"`, `key_ops = ["verify"]`), rejecting private fields (`d`), duplicate `kid`s, and weak small-order points.
  - Verifies exact original signed bytes with `ed25519-dalek` `verify_strict`.
  - Validates exact trusted `iss`, intended API `aud` (single-audience by default), `sub`, `client_id`, `jti`, integer UTC seconds `iat`/`nbf`/`exp` with checked arithmetic, ordering, maximum lifetime cap, and bounded clock skew, plus optional `tenant`, `sid`, `purpose`, and `scope`/`scopes`.
- **Thin C-ABI Adapter (`crates/auth-ffi`, `cdylib` + `rlib`, `include/nddev_auth.h`):**
  - Process-local nonzero generation-tagged `uint64_t` handles with no stale reuse and fork safety.
  - `nddev_auth_v1_verify` is **100% local and lock-free** over atomic immutable JWKS snapshots (`ArcSwap`), never performing network I/O.
  - Caller-owned bounded UTF-8 JSON output (`schema_version = 1`, length excludes NUL); `out == NULL && capacity == 0` performs an exact size query; zero partial output on short buffers; `*written` zeroed on all other errors; `catch_unwind` at every `extern "C"` entry point.
  - Optional background JWKS refresh runs on one lazily-initialized library-owned worker thread with a single-threaded Tokio runtime + `reqwest` (`default-features = false`, explicit `rustls` + `aws-lc-rs`, zero OpenSSL, strict HTTPS, no redirects, `ETag`/`304`, bounded streaming body cap, jittered early refresh, hard expiry cutoff, and deterministic thread join when the last URI handle closes).
  - Offline static-JWKS policies allocate **zero** background threads and **zero** networking/TLS state.
  - Platform-correct artifacts and strict symbol allowlist (`nddev_auth_v1_*` only): `libnddev_auth_verify.so.1` (Linux ELF SONAME), `libnddev_auth_verify.1.dylib` (macOS), and `nddev_auth_verify.dll` + `.dll.lib` (Windows).

## C23 ABI (`include/nddev_auth.h`)

Generated deterministically via `cbindgen` and drift-checked on every test run:

```c
uint32_t nddev_auth_v1_abi_version(void); // 0x00010000
int32_t  nddev_auth_v1_open(const uint8_t *policy, size_t policy_len, uint64_t *out_handle);
int32_t  nddev_auth_v1_refresh(uint64_t handle);
int32_t  nddev_auth_v1_verify(uint64_t handle,
                              const uint8_t *jwt, size_t jwt_len,
                              uint8_t *out, size_t capacity, size_t *written);
int32_t  nddev_auth_v1_close(uint64_t handle);
```

Status codes (`int32_t`):

| Code | Constant | Meaning |
| --- | --- | --- |
| `0` | `NDDEV_AUTH_STATUS_OK` | Verification or operation succeeded |
| `1` | `NDDEV_AUTH_STATUS_INVALID_ARGUMENT` | Invalid pointer, length, buffer overlap, or policy JSON |
| `2` | `NDDEV_AUTH_STATUS_INVALID_HANDLE` | Zero, unknown, or already-closed handle |
| `3` | `NDDEV_AUTH_STATUS_KEYSET_UNAVAILABLE` | Remote JWKS cache is cold or past hard expiry cutoff |
| `4` | `NDDEV_AUTH_STATUS_INVALID_TOKEN` | Token failed structural, cryptographic, header, or claim checks |
| `5` | `NDDEV_AUTH_STATUS_BUFFER_TOO_SMALL` | Caller buffer too small (`*written` holds exact required bytes) |
| `6` | `NDDEV_AUTH_STATUS_BUSY` | Handle table full or background subsystem busy |
| `7` | `NDDEV_AUTH_STATUS_INTERNAL` | Internal error or forked-process runtime misuse |

## Policy JSON Schema

```json
{
  "issuer": "https://issuer.example.test",
  "audience": "https://api.example.test",
  "static_jwks": { "keys": [ ... ] },
  "jwks_uri": "https://issuer.example.test/.well-known/jwks.json",
  "clock_skew_secs": 30,
  "max_token_lifetime_secs": 3600,
  "max_token_bytes": 16384,
  "max_jwks_bytes": 262144,
  "max_jwks_keys": 64,
  "jwks_refresh_interval_secs": 300,
  "jwks_hard_ttl_secs": 3600
}
```

At least one of `static_jwks` or `jwks_uri` (`https://` only) must be provided. Optional fields also include `allow_multiple_audiences`, `required_tenant`, `required_purpose`, `tls_ca_pem`, `http_connect_timeout_ms`, `http_read_timeout_ms`, and `unknown_kid_refresh_cooldown_secs`.

## Repository Layout

- `crates/auth-verifier-core/` — `#![forbid(unsafe_code)]` pure-Rust verifier core
- `crates/auth-ffi/` — Thin C-ABI `cdylib` + `rlib`, handle registry, lock-free snapshot reader, lazy AWS-LC HTTPS refresher
- `docs/access-token.md` — The access token contract that the next release (0.2.0) follows
- `vectors/` — Test tokens for that contract, for verifiers in any language
- `crates/auth-vectors/` — The program that writes the test tokens
- `include/nddev_auth.h` — Generated C23/C++23 public header
- `vectors/v1/` — Test tokens for the format of release 0.1
- `bindings/c23/` — Strict C23 direct-link & `dlopen` test suite
- `bindings/cpp23/` — Header-only C++23 move-only RAII wrapper (`std::span`, `std::expected`) & test suite
- `bindings/r/` — R package with registered `.Call` C shim (`EXTPTRSXP` wrapping `uint64_t`) & test suite
- `bindings/mojo/` — Mojo 1.3 CPU host binding (`std.ffi.external_call`, `OwnedDLHandle`, contiguous `UInt8` buffers) & test suite. `AuthVerifier` methods are declared `raises`: they raise if a library symbol cannot be resolved, while verification failures are still returned as status codes.

## Building & Testing Locally

```sh
# Rust unit, conformance, header-sync, FFI contract, and real local TLS 1.3 HTTPS tests
cargo test --workspace
cargo clippy --workspace --all-targets -- -D warnings

# Build cdylib and stage SONAME/versioned layout
cargo build --release -p nddev-auth-ffi
./scripts/stage-artifacts.sh release dist

# Compile & run real C23 and C++23 binding tests
make -C bindings/c23 test
make -C bindings/cpp23 test

# Run the R and Mojo binding tests (need `R` and `mojo` on PATH)
make -C bindings/r test
make -C bindings/mojo test
```

### R and Mojo

CI tests these bindings on Linux x86_64 (`ubuntu-24.04`) only, with **R 4.6.2** and **Mojo 1.3.0**. Other versions and platforms, including the Windows build of the R package, are untested.

To install the R package, point `NDDEV_AUTH_PREFIX` at the absolute path of the staged `dist` directory. The library is loaded from that path at run time, so keep it in place. The variable may be omitted only when installing from `bindings/r` inside this repository.

```sh
NDDEV_AUTH_PREFIX="$PWD/dist" R CMD INSTALL --preclean bindings/r
```

Mojo is available from PyPI:

```sh
python3 -m venv .venv && . .venv/bin/activate
pip install mojo-compiler==1.3.0
```

## Supported Release Targets

- `x86_64-unknown-linux-gnu` (`ubuntu-24.04`)
- `aarch64-unknown-linux-gnu` (`ubuntu-24.04-arm`)
- `aarch64-apple-darwin` (`macos-15`)
- `x86_64-pc-windows-msvc` (`windows-2025`)

> Note: Offline signature and freshness verification proves token authenticity and bounded validity only; stateful authorization and revocation enforcement remain the responsibility of the consuming application.

## License

Licensed under the Apache License, Version 2.0 ([Apache-2.0](LICENSE)).
