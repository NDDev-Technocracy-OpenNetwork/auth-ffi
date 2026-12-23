# auth-ffi

Access-token verifier for nine languages — some through the shared native library, some written directly in the language itself. Checks an access token and says **who** is calling: which person or service, in which organization and at which place.

It does not say what the caller may do, and it cannot know that a token was revoked. Roles, permissions and revocation stay in your application.

- Coming from 0.2 or 0.1? See [`CHANGELOG.md`](CHANGELOG.md).
- The token format is an open contract: [`docs/access-token.md`](docs/access-token.md). You can write a verifier from it in any language.
- [`vectors/`](vectors/README.md) has test tokens with the expected answers. Every binding here passes all of them.
- Tokens are signed with Ed25519 or ML-DSA-44 / ML-DSA-65 (RFC 9964) and checked with AWS-LC. Keys are downloaded over TLS 1.3 only with rustls and AWS-LC (`X25519MLKEM768`). There is no OpenSSL.

## Languages

| Language | Where | Tested in CI on |
| --- | --- | --- |
| Rust | [`crates/auth-verifier/`](crates/auth-verifier), [`crates/auth-verifier-core/`](crates/auth-verifier-core), [`examples/rust/`](examples/rust) | Linux x86_64 and ARM, macOS, Windows |
| C23, C++23 | [`include/`](include), [`bindings/cpp23/`](bindings/cpp23) | Linux x86_64 and ARM, macOS, Windows |
| Dart 3.14.5 | [`bindings/dart/`](bindings/dart) | Linux x86_64 and ARM, macOS, Windows |
| R 4.6.2 | [`bindings/r/`](bindings/r) | Linux x86_64 |
| Mojo 1.3.0 | [`bindings/mojo/`](bindings/mojo), [`docs/connect-mojo.md`](docs/connect-mojo.md) | Linux x86_64 |

Every one of them is tested with the whole set of tokens and gives the same answers and reasons.

## Quick start in C

```c
#include "nddev_auth.h"

const char *policy =
    "{\"issuer\":\"https://issuer.example\","
    "\"audience\":\"https://api.example\","
    "\"allowed_principal_kinds\":[\"interactive\"],"
    "\"jwks_uri\":\"https://issuer.example/access-keys.json\"}";

uint64_t verifier = 0;
if (nddev_auth_v1_open((const uint8_t *)policy, strlen(policy), &verifier) != NDDEV_AUTH_STATUS_OK) {
    /* The policy is wrong. */
}

uint8_t answer[NDDEV_AUTH_V1_MAX_OUTPUT_BYTES];
size_t length = 0;
int32_t reason = 0;
int32_t status = nddev_auth_v1_verify_with_reason(
    verifier, token, token_length, answer, sizeof(answer), &length, &reason);
if (status == NDDEV_AUTH_STATUS_OK) {
    /* answer[0..length] is JSON, see below. */
} else if (status == NDDEV_AUTH_STATUS_INVALID_TOKEN) {
    /* Tell the sender only that the token is not valid. */
    log_line("token refused: %s", nddev_auth_v1_reason_name(reason));
}
```

## Policy

```json
{
  "issuer": "https://issuer.example",
  "audience": "https://api.example",
  "allowed_principal_kinds": ["interactive", "service"],
  "required_tenant_id": "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
  "required_place_id": "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01",
  "jwks_uri": "https://issuer.example/access-keys.json"
}
```

| Setting | Meaning |
| --- | --- |
| `issuer`, `audience` | Required. Exact strings. |
| `allowed_principal_kinds` | Required, no default. Any of `interactive` (a person) and `service`. |
| `required_tenant_id`, `required_place_id` | Optional lowercase UUIDs. Accept only this organization or this place. |
| `jwks_uri` | `https://` address of the keys for **access tokens**. Not the address of the keys for ID tokens. |
| `static_jwks` | The key set itself, as an object or as a string. Use it without a network, or together with `jwks_uri` until the first download. One of the two is required. |
| `clock_skew_secs` | 0 to 300, default 30. |
| `max_token_lifetime_secs` | 1 to 3600, default 3600. |
| `tls_ca_pem` | Own root certificates for `jwks_uri`. |
| `max_jwks_bytes`, `max_jwks_keys` | At most 262144 and 64, which are the defaults. |
| `jwks_refresh_interval_secs`, `jwks_hard_ttl_secs` | How often keys are refreshed (300), and how long they may be used if that fails (3600). |
| `http_connect_timeout_ms`, `http_read_timeout_ms`, `unknown_kid_refresh_cooldown_secs` | 3000, 5000 and 30. The last one is how often a token with an unknown key id may start a download, at least 30. |

A policy with an unknown, repeated or `null` setting is refused. A typing error or an empty variable cannot switch a check off.

## Answer

```json
{
  "schema_version": 3,
  "kid": "access-1",
  "iss": "https://issuer.example",
  "aud": "https://api.example",
  "sub": "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01",
  "client_id": "web",
  "jti": "01a29c49-73a1-711e-b277-d8afbb4b2522",
  "token_use": "access",
  "principal_kind": "interactive",
  "tenant_id": "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
  "place_id": "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01",
  "sid": "session-1",
  "membership_ver": 7,
  "auth_time": 1799999000,
  "iat": 1799999990,
  "nbf": 1799999990,
  "exp": 1800000900,
  "scopes": ["profile"],
  "amr": ["pwd", "totp"],
  "cnf_jkt": "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"
}
```

`place_id`, `sid`, `membership_ver`, `auth_time` and `cnf_jkt` are left out if the token does not have them. The [contract](docs/access-token.md#fields) explains every field.

## C functions

The header is [`include/nddev_auth.h`](include/nddev_auth.h).

| Function | What it does |
| --- | --- |
| `nddev_auth_v1_abi_version` | Version of the library: major in the upper 16 bits, minor in the lower. Now 1.2. |
| `nddev_auth_v1_open` | Makes a verifier from a policy. |
| `nddev_auth_v1_verify` | Checks a token. Never uses the network. |
| `nddev_auth_v1_verify_with_reason` | The same, and also gives the reason for a refusal. |
| `nddev_auth_v1_reason_name` | Name of a reason, such as `expired`. |
| `nddev_auth_v1_refresh` | Asks for new keys in the background. |
| `nddev_auth_v1_close` | Closes the verifier. Other threads may still be using it: they get `INVALID_HANDLE`. |

**A reason is for your log. Never show it to the sender of the token.**

| Code | Status | Meaning |
| --- | --- | --- |
| `0` | `OK` | Done |
| `1` | `INVALID_ARGUMENT` | Wrong pointer, overlapping buffers, or a policy that was refused |
| `2` | `INVALID_HANDLE` | The verifier does not exist or was closed |
| `3` | `KEYSET_UNAVAILABLE` | No keys yet, or they are too old. This is not about the token: answer with HTTP 503, not 401 |
| `4` | `INVALID_TOKEN` | The token is not valid |
| `5` | `BUFFER_TOO_SMALL` | `*written` has the size you need |
| `6` | `BUSY` | Too many open verifiers |
| `7` | `INTERNAL` | An error in the library, or use after `fork` |

A verifier with only `static_jwks` starts no threads. With `jwks_uri`, all verifiers share one background thread. It follows no redirects and keeps the last good keys if a download fails.

## Rust

See [`docs/connect-rust.md`](docs/connect-rust.md) for the full integration guide and [`examples/rust/`](examples/rust) for a runnable Axum service.

Neither crate is on crates.io. Take the `.crate` files from a [release](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/releases), or depend on a tag:

```toml
# High-level async verifier: strict TLS 1.3 + X25519MLKEM768 JWKS refresh, DPoP Bearer protection, optional Axum extractor
nddev-auth-verifier = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi", tag = "v0.3.0", features = ["axum"] }

# Or the zero-network pure-Rust core directly
nddev-auth-verifier-core = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi", tag = "v0.3.0" }
```

With `nddev-auth-verifier`, keys are downloaded on demand over TLS 1.3 (`X25519MLKEM768`) and refreshed in the background:

```rust
let policy = AccessPolicy::new(issuer, audience, &[PrincipalKind::Interactive])?;
let verifier = TokenVerifier::new("https://issuer.example/.well-known/jwks.json", policy)?;
let caller = verifier.verify_bearer(token).await?;
```

With `nddev-auth-verifier-core`, there is no network and no unsafe code. Keys come from a function, so they can live anywhere:

```rust
let keys = KeySet::from_json(jwks)?;
let policy = AccessPolicy::new(issuer, audience, &[PrincipalKind::Interactive])?;
let caller = verify_access_token(token, &policy, |kid| keys.get(kid), now)?;
```

`verify_signed` is the lower layer. It checks only the form and the signature of a token of any `typ`.

## Repository Layout

- `crates/auth-verifier-core/` — `#![forbid(unsafe_code)]` pure-Rust verifier core (`EdDSA`/`Ed25519`, `ML-DSA-44`, `ML-DSA-65`)
- `crates/auth-verifier/` — `#![forbid(unsafe_code)]` async Rust verifier (`nddev-auth-verifier`): strict TLS 1.3 + `X25519MLKEM768` JWKS refresh, `TokenVerifier`, `DPoP` `cnf_jkt` Bearer rejection, optional Axum `LocalJwksPrincipal`
- `crates/auth-ffi/` — Thin C-ABI `cdylib` + `rlib`, handle registry, lock-free snapshot reader, lazy AWS-LC HTTPS refresher
- `examples/rust/` — Minimal Axum service wired with the 6-env contract (`PORT`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_JWKS_URL`, `AUTH_CA_CERT`, `AUTH_ME_URL`)
- `docs/access-token.md` — The access token contract
- `docs/connect-rust.md` — Rust integration guide (`TokenVerifier`, `LocalJwksPrincipal`, key rotation, revocation)
- `docs/connect-c23.md`, `docs/connect-cpp23.md` — Connecting C23 and C++23 services from a release archive
- `examples/c23/`, `examples/cpp23/` — Minimal POSIX HTTP/1.1 protected service examples and end-to-end TLS 1.3 test harness (`examples/test-service.sh`)
- `vectors/` — Test tokens for that contract, for verifiers in any language
- `crates/auth-vectors/` — The program that writes the test tokens
- `crates/auth-rule-switch/` — Test only: removes every rule of the verifier once and checks that the test tokens notice
- `include/nddev_auth.h` — Generated C23/C++23 public header
- `bindings/c23/` — Strict C23 direct-link & `dlopen` test suite
- `bindings/cpp23/` — Header-only C++23 move-only RAII wrapper (`std::span`, `std::expected`) & test suite
- `bindings/r/` — R package with registered `.Call` C shim (`EXTPTRSXP` wrapping `uint64_t`) & test suite
- `bindings/dart/` — Dart package for servers and tools (`package:ffi`, `NativeFinalizer`) & test suite
- `bindings/mojo/` — Mojo 1.3 CPU host binding (`std.ffi.external_call`, `OwnedDLHandle`, contiguous `UInt8` buffers) & test suite. `AuthVerifier` methods are declared `raises`: they raise if a library symbol cannot be resolved, while verification failures are still returned as status codes. See [`docs/connect-mojo.md`](docs/connect-mojo.md) and [`examples/mojo/`](examples/mojo).

## Building & Testing Locally

```sh
# Rust unit, conformance, header-sync, FFI, verifier, example, and real local TLS 1.3 HTTPS tests
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings
cargo test --manifest-path examples/rust/Cargo.toml --locked

# Build cdylib and stage SONAME/versioned layout
cargo build --release -p nddev-auth-ffi
./scripts/stage-artifacts.sh release dist

# Compile & run real C23 and C++23 binding tests and protected service examples
make -C bindings/c23 test
make -C bindings/cpp23 test
make -C examples/c23 test
make -C examples/cpp23 test

# Run the Dart binding tests (need `dart` on PATH)
make -C bindings/dart lint test

# Run the R and Mojo binding tests (need `R` and `mojo` on PATH)
make -C bindings/r test
make -C bindings/mojo test
```

### Dart

For servers and tools. An application on a phone or in a browser does not check tokens, its server does.

```sh
dart pub add 'nddev_auth@{git:{url: https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi, ref: v0.3.0, path: bindings/dart}}'
```

The package does not contain the C library. Take it from a [release](https://github.com/NDDev-Technocracy-OpenNetwork/auth-ffi/releases), version 0.3.0 or later, and point `NDDEV_AUTH_VERIFY_LIB` at it or place it next to your binary. See [`docs/connect-dart.md`](docs/connect-dart.md), [`bindings/dart/README.md`](bindings/dart/README.md), and the example service in [`examples/dart/`](examples/dart).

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

## License

Licensed under the Apache License, Version 2.0 ([Apache-2.0](LICENSE)).
