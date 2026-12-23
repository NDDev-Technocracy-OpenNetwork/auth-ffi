# Oxi Auth Verify project map

The verifier is a library inside the consuming application. There is no verifier database to migrate, operator account to create or sign-in server to deploy here. [Oxi Auth 1.0.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/releases/tag/v1.0.0) uses [Oxi Auth Verify 0.4.0](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/tag/v0.4.0).

| Task | Start here |
| --- | --- |
| Select a binding, supported platform or sample service | [Language table](../README.md#languages), [targets](../README.md#supported-release-targets), [examples](../examples) |
| Understand the claims, JWKS and refusal rules | [Token contract](access-token.md), [shared vectors](../vectors/README.md) |
| Change a Rust library or the C ABI | [Core](../crates/auth-verifier-core), [Rust client](../crates/auth-verifier), [C ABI](../crates/auth-ffi), [headers](../include) |
| Test, package and diagnose a release | [Checks](../CONTRIBUTING.md), [release workflow](../.github/workflows/release.yaml), [changes](../CHANGELOG.md) |
| Sign in, check a live session or recover the issuer | [Issuer connection guide](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/blob/v1.0.0/docs/connect.md), [operations](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/blob/v1.0.0/docs/operations.md) |

## Verify the release

From the verifier checkout, fetch and verify the tag with your trusted signing key. Run the following in Bash with GitHub CLI, `jq` and GNU coreutils. Keep the downloaded files together. The source revision in `SOURCE.json` is the signed tag's commit. For this release, a separate workflow revision built that checkout. Check the provenance of the manifest before using it to verify the other assets.

```bash
set -euo pipefail
repo=NDDev-Technocracy-OpenNetwork/oxi-auth-verify
git fetch origin tag v0.4.0
git verify-tag v0.4.0
source_commit=$(git rev-parse 'v0.4.0^{}')
tag_object=$(git rev-parse v0.4.0)
mkdir verify-0.4.0
cd verify-0.4.0
gh release download v0.4.0 --repo "$repo"
workflow=97c105be868159b747c80061cb4a49b5b59ecbbc
for file in *; do
  gh attestation verify "$file" --repo "$repo" \
    --signer-workflow "$repo/.github/workflows/release.yaml" \
    --source-ref refs/heads/main --source-digest "$workflow"
done
jq -e --arg commit "$source_commit" --arg tag "$tag_object" --arg run "$workflow" \
  '.tag == "v0.4.0" and .commit == $commit and .tag_object == $tag and .workflow_commit == $run' SOURCE.json
sha256sum --check --strict SHA256SUMS.txt
```

## Deploy and test

1. Follow the [installation instructions](../README.md#installation) for the selected language. Keep the binding, headers and native library on the same release. For applications that use a package manager, commit the resolved dependency lockfile.
2. Configure the expected issuer and audience and the trusted HTTPS JWKS endpoint. Sign in through the issuer. Check a valid request, a refused request and the response after logout using the [live harness](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth/blob/v1.0.0/docs/live-harness.md). A local verification alone cannot establish whether the session is still active.
3. Check the specific action and place against current rights before accessing protected data. Never log the access token or put it in a URL.

## Roll back and recover

Keep the previous verified application image, dependency lockfile and matching native libraries. If the rollout fails, restore them together and repeat the access checks. Check that the issuer still supports the algorithms and keys needed by that application version.

If key retrieval fails, check the issuer, audience, clock, certificate chain and JWKS address. Restore the trusted configuration and refresh keys through the normal verifier path. Keep verification enabled. For issuer or signing-key recovery follow the issuer's operations guide above.
