# Working on Oxi Auth Verify

Read the [project map](docs/project-map.md), [access token contract](docs/access-token.md), [contribution guide](CONTRIBUTING.md) and [security policy](SECURITY.md) first. This repository verifies access tokens. Sign-in, sessions and live authorization belong to [Oxi Auth](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth).

## Changes and checks

- Branch from `main`, sign commits and open a pull request to `main` linked to its tracking issue. Keep the [GitHub-hosted checks](.github/workflows/ci.yaml) intact.
- Update the contract, shared vectors and all nine implementations together for a change in accepted tokens or refusal semantics. Keep the Rust verifier crates free of unsafe code and preserve the C ABI export list.
- Run the [checks for the affected languages](README.md#building--testing-locally). For public header changes include `cargo test --locked -p oxi-auth-ffi --test header_sync`. For workflow changes include `actionlint`.
- Use synthetic fixtures only. Keep credentials, private keys, real tokens, user data and local paths out of examples, logs and reports. Use private vulnerability reporting for sensitive findings.
- Keep release assets, source tags, platform instructions and the [change log](CHANGELOG.md) consistent. A documentation merge does not authorize a release, a tag change or package publication.
