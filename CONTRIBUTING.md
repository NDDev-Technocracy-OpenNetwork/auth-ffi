# Contributing to oxi-auth-verify

Thank you for your interest in contributing to `oxi-auth-verify`.

## Scope and Contract First

Every language implementation in this repository implements the exact same [Access Token Contract](docs/access-token.md) and must pass every vector in [`vectors/`](vectors/README.md) with identical outcomes and refusal reasons.

- Any change to token or JWKS validation rules must update `docs/access-token.md`, `crates/auth-vectors/`, `vectors/`, and all 9 language implementations together.
- Do not add OpenSSL, `native-tls`, or `ring` dependencies to the Rust crates or native binaries.
- Keep `crates/auth-verifier-core/` and `crates/auth-verifier/` `#![forbid(unsafe_code)]`.
- Keep the C ABI symbol allowlist strict: only `oxi_auth_verify_v1_*` and the deprecated `nddev_auth_v1_*` compatibility wrappers may be exported from `liboxi_auth_verify`.

## Local Checks Before Opening a Pull Request

Run the checks for the languages you touched (see [`README.md`](README.md#building--testing-locally)):

- Rust: `cargo test --workspace --all-features --locked` and `cargo clippy --workspace --all-targets --all-features --locked -- -D warnings`
- C ABI headers: ensure `cargo test -p oxi-auth-ffi --test header_sync` passes (regenerate with `OXI_UPDATE_HEADER=1`)
- Language bindings & examples: run the corresponding `Makefile` / `go test -race` / `uv run pytest` + `ruff` + `ty` / `bun run check` + `bun test`
- Workflows: run `actionlint` if you touch `.github/workflows/`

## Commits & Licensing

- Use [Conventional Commits](https://www.conventionalcommits.org/) (`feat`, `fix`, `docs`, `chore`, `test`, `ci`).
- All contributions are licensed under the [Apache License, Version 2.0](LICENSE).
