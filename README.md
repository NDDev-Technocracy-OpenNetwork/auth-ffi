Part of the **oxi** open-source family ([oxi-auth](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth) and [oxi-auth-verify](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify)).

# oxi-auth-verify

Start with the [project map and deployment checklist](docs/project-map.md). The [0.4.0 release](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/tag/v0.4.0) is the verifier used with [Oxi Auth 1.0.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/releases/tag/v1.0.0). The two projects are versioned independently.

[![CI](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/actions/workflows/ci.yaml/badge.svg)](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/actions/workflows/ci.yaml)
[![Release](https://img.shields.io/github/v/release/NDDev-Technocracy-OpenNetwork/oxi-auth-verify)](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases)
[![License: Apache-2.0](https://img.shields.io/badge/License-Apache_2.0-blue.svg)](LICENSE)

Access-token verifier for nine languages — **Rust**, **C23**, **C++23**, **Go**, **Python**, **TypeScript**, **Dart**, **R**, and **Mojo** — implementing [Access Token Contract v3](docs/access-token.md). Checks an access token locally and says **who** is calling: which person or service, in which organization, and at which place.

It does not say what the caller may do, and it cannot know that a token was revoked seconds ago. Roles, permissions, and live revocation stay in your application.

- Migrating from `auth-ffi` 0.3.0 or earlier? See [`CHANGELOG.md`](CHANGELOG.md).
- The token format and JWKS rules are an open contract: [`docs/access-token.md`](docs/access-token.md).
- Shared cross-language test vectors live in [`vectors/`](vectors/README.md). Every implementation here passes the full suite and produces identical answers and refusal reasons.
- Tokens are signed with **Ed25519** (`EdDSA` / `Ed25519`) or post-quantum **ML-DSA-44 / ML-DSA-65** (RFC 9964 / FIPS 204), carry optional DPoP confirmation (`cnf.jkt`, RFC 9449), and download public keys over **TLS 1.3 only** with hybrid post-quantum key exchange (`X25519MLKEM768`). Native binaries use rustls + AWS-LC with zero OpenSSL.

## Languages

| Language | Package / Entry Point | Implementation | Integration Guide | Example | Tested in CI on |
| --- | --- | --- | --- | --- | --- |
| **Rust** | `oxi-auth-verify`, `oxi-auth-verify-core` | Pure Rust + AWS-LC (`#![forbid(unsafe_code)]`) | [`docs/connect-rust.md`](docs/connect-rust.md) | [`examples/rust/`](examples/rust) | Linux x86_64 & ARM64, macOS, Windows |
| **C23** | `include/oxi_auth_verify.h`, `liboxi_auth_verify` | Native C ABI (`cdylib`) | [`docs/connect-c23.md`](docs/connect-c23.md) | [`examples/c23/`](examples/c23) | Linux x86_64 & ARM64, macOS, Windows |
| **C++23** | `bindings/cpp23/include/oxi_auth_verify.hpp` | Header-only RAII over C ABI | [`docs/connect-cpp23.md`](docs/connect-cpp23.md) | [`examples/cpp23/`](examples/cpp23) | Linux x86_64 & ARM64, macOS, Windows |
| **Go** | `github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go` | Pure Go 1.27+ stdlib (zero deps) | [`docs/connect-go.md`](docs/connect-go.md) | [`examples/go/`](examples/go) | Linux x86_64 |
| **Python** | `oxi-auth-verify` (`oxi_auth_verify`) | Pure Python 3.13+ ML-DSA + PyNaCl Ed25519 | [`docs/connect-python.md`](docs/connect-python.md) | [`examples/python/`](examples/python) | Linux x86_64 |
| **TypeScript** | `oxi-auth-verify` (Bun 1.5+ / Node 24+) | Pure TypeScript (zero runtime deps) | [`docs/connect-typescript.md`](docs/connect-typescript.md) | [`examples/typescript/`](examples/typescript) | Linux x86_64 |
| **Dart** | `oxi_auth_verify` (`bindings/dart`) | `package:ffi` + `NativeFinalizer` over C ABI | [`docs/connect-dart.md`](docs/connect-dart.md) | [`examples/dart/`](examples/dart) | Linux x86_64 & ARM64, macOS, Windows |
| **R** | `oxiauthverify` (`bindings/r`) | Registered `.Call` C shim over C ABI | [`docs/connect-r.md`](docs/connect-r.md) | [`examples/r/`](examples/r) | Linux x86_64 (R 4.6.2) |
| **Mojo** | `oxi_auth_verify.mojo` (`bindings/mojo`) | `OwnedDLHandle` / `external_call` over C ABI | [`docs/connect-mojo.md`](docs/connect-mojo.md) | [`examples/mojo/`](examples/mojo) | Linux x86_64 (Mojo 1.3.0) |

## Installation

For binary and language archives, [download and verify the release files](docs/project-map.md#verify-the-release) in a clean directory before using the commands below. Choose the archive for your platform.

```sh
# Rust (add to Cargo.toml)
cargo add oxi-auth-verify --git https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify --tag v0.4.0 --features axum

# C23 / C++23 / Mojo (prebuilt release archive for Linux x86_64; see Releases for ARM64/macOS/Windows)
tar -xzf oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu.tar.gz

# Go (1.27+)
go get github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go@v0.4.0

# Python (3.13+, wheel from Releases)
uv pip install ./oxi_auth_verify-0.4.0-py3-none-any.whl

# TypeScript (Bun 1.5+ / Node 24+, .tgz from Releases)
bun add ./oxi-auth-verify-0.4.0.tgz

# Dart (3.11+ servers & CLI tools; pair with liboxi_auth_verify from Releases)
dart pub add 'oxi_auth_verify@{git:{url: https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify, ref: v0.4.0, path: bindings/dart}}'

# R (4.x; point OXI_AUTH_VERIFY_PREFIX at the unpacked release archive)
OXI_AUTH_VERIFY_PREFIX=/opt/oxi-auth-verify R CMD INSTALL oxiauthverify_0.4.0.tar.gz
```

For projects that install Python and TypeScript directly from GitHub Releases, the pinned download commands are also available. Use the local paths above to install the exact bytes you verified.

```sh
uv pip install https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi_auth_verify-0.4.0-py3-none-any.whl
bun add https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi-auth-verify-0.4.0.tgz
```

## Quick Start in C23

```c
#include "oxi_auth_verify.h"

const char *policy =
    "{\"issuer\":\"https://issuer.example\","
    "\"audience\":\"https://api.example\","
    "\"allowed_principal_kinds\":[\"interactive\"],"
    "\"jwks_uri\":\"https://issuer.example/access-keys.json\"}";

uint64_t verifier = 0;
if (oxi_auth_verify_v1_open((const uint8_t *)policy, strlen(policy), &verifier) != OXI_AUTH_VERIFY_STATUS_OK) {
    /* The policy is wrong. */
}

uint8_t answer[OXI_AUTH_VERIFY_V1_MAX_OUTPUT_BYTES];
size_t length = 0;
int32_t reason = 0;
int32_t status = oxi_auth_verify_v1_verify_with_reason(
    verifier, token, token_length, answer, sizeof(answer), &length, &reason);
if (status == OXI_AUTH_VERIFY_STATUS_OK) {
    /* answer[0..length] is JSON, see below. */
} else if (status == OXI_AUTH_VERIFY_STATUS_INVALID_TOKEN) {
    /* Tell the sender only that the token is not valid. */
    log_line("token refused: %s", oxi_auth_verify_v1_reason_name(reason));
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

A policy with an unknown, repeated, or `null` setting is refused. A typo or empty variable cannot silently switch a check off.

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

`place_id`, `sid`, `membership_ver`, `auth_time`, and `cnf_jkt` are omitted if the token does not have them. The [contract](docs/access-token.md#fields) explains every field.

## C ABI Functions & 0.3.0 Compatibility

The primary header is [`include/oxi_auth_verify.h`](include/oxi_auth_verify.h).

| Function | What it does |
| --- | --- |
| `oxi_auth_verify_v1_abi_version` | Version of the library: major in the upper 16 bits, minor in the lower. Now 1.2 (`0x00010002`). |
| `oxi_auth_verify_v1_open` | Makes a verifier from a policy. |
| `oxi_auth_verify_v1_verify` | Checks a token. Never uses the network. |
| `oxi_auth_verify_v1_verify_with_reason` | The same, and also gives the reason for a refusal. |
| `oxi_auth_verify_v1_reason_name` | Name of a reason, such as `expired`. |
| `oxi_auth_verify_v1_refresh` | Asks for new keys in the background. |
| `oxi_auth_verify_v1_close` | Closes the verifier. Other threads may still be using it: they get `INVALID_HANDLE`. |

For smooth migration from 0.3.0, `liboxi_auth_verify` also exports the seven deprecated `nddev_auth_v1_*` compatibility symbols delegating to `oxi_auth_verify_v1_*`, alongside [`include/nddev_auth.h`](include/nddev_auth.h) and [`bindings/cpp23/include/nddev_auth.hpp`](bindings/cpp23/include/nddev_auth.hpp). All deprecated `nddev_auth*` names and `NDDEV_AUTH_VERIFY_LIB` fallbacks are planned for removal in **1.0.0**.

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

```toml
# High-level async verifier: strict TLS 1.3 + X25519MLKEM768 JWKS refresh, DPoP Bearer protection, optional Axum extractor
oxi-auth-verify = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify", tag = "v0.4.0", features = ["axum"] }

# Or the zero-network pure-Rust core directly
oxi-auth-verify-core = { git = "https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify", tag = "v0.4.0" }
```

```rust
use oxi_auth_verify::{AccessPolicy, PrincipalKind, TokenVerifier};

let policy = AccessPolicy::new(issuer, audience, &[PrincipalKind::Interactive])?;
let verifier = TokenVerifier::new("https://issuer.example/.well-known/jwks.json", policy)?;
let caller = verifier.verify_bearer(token).await?;
```

## Repository Layout

- `crates/auth-verifier-core/` — `#![forbid(unsafe_code)]` pure-Rust verifier core (`oxi-auth-verify-core`)
- `crates/auth-verifier/` — `#![forbid(unsafe_code)]` async Rust verifier (`oxi-auth-verify`) with strict TLS 1.3 + `X25519MLKEM768`, DPoP Bearer rejection, and optional Axum `LocalJwksPrincipal`
- `crates/auth-ffi/` — Thin C-ABI `cdylib` (`oxi-auth-ffi` -> `liboxi_auth_verify`), handle registry, lock-free snapshot reader, lazy AWS-LC HTTPS refresher
- `include/oxi_auth_verify.h` — Generated primary C23/C++23 header (`include/nddev_auth.h` kept for 0.3.0 compatibility until 1.0.0)
- `bindings/{c23,cpp23,go,python,typescript,dart,r,mojo}/` — Language packages and full vector conformance test suites
- `examples/{rust,c23,cpp23,go,python,typescript,dart,r,mojo}/` — Minimal protected HTTP services implementing the 6-env contract (`PORT`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_JWKS_URL`, `AUTH_CA_CERT`, `AUTH_ME_URL`)
- `docs/access-token.md` — The open access-token contract (version 3)
- `docs/connect-<lang>.md` — Step-by-step integration guides for all 9 languages
- `vectors/` — Official cross-language test vectors
- `crates/auth-vectors/` — Generator for `vectors/` and live test fixtures
- `crates/auth-rule-switch/` — Test-only mutation check proving that every removed rule is caught by `vectors/`

## Building & Testing Locally

```sh
# Rust workspace, clippy, and Rust Axum example
cargo test --workspace --all-features --locked
cargo clippy --workspace --all-targets --all-features --locked -- -D warnings

# Build cdylib and stage SONAME/versioned layout
cargo build --release -p oxi-auth-ffi --locked
./scripts/stage-artifacts.sh release dist
./scripts/check-no-rule-switch.sh dist/lib/liboxi_auth_verify.so.1

# C23 and C++23 bindings and examples
make -C bindings/c23 test
make -C bindings/cpp23 test
make -C examples/c23 test
make -C examples/cpp23 test

# Go, Python, and TypeScript (pure native verifiers)
(cd bindings/go && go vet ./... && go test -race ./...)
(cd examples/go && go vet ./... && go test -race ./...)
(cd bindings/python && uv run ruff check . && uv run ty check && uv run pytest)
uv run --project bindings/python pytest examples/python/test_protected_service.py
(cd bindings/typescript && bun install --frozen-lockfile && bun run check && bun test && bun run build)
bun test examples/typescript/service.test.ts

# Dart, R, and Mojo bindings and examples
make -C bindings/dart lint && make -C bindings/dart test && make -C bindings/dart damaged && make -C bindings/dart benchmark
make -C examples/dart lint test
make -C bindings/r test && make -C examples/r test
make -C bindings/mojo test && make -C examples/mojo test
```

## Supported Release Targets

- `x86_64-unknown-linux-gnu` (`ubuntu-24.04`)
- `aarch64-unknown-linux-gnu` (`ubuntu-24.04-arm`)
- `aarch64-apple-darwin` (`macos-15`)
- `x86_64-pc-windows-msvc` (`windows-2025`)

## Security & Contributing

- Security policy and vulnerability reporting: [`SECURITY.md`](SECURITY.md)
- Contributing guidelines: [`CONTRIBUTING.md`](CONTRIBUTING.md)
- License: Apache License, Version 2.0 ([`LICENSE`](LICENSE), [`NOTICE`](NOTICE))
