# Security Policy

## Supported Versions

Security fixes are released for the latest minor version of `oxi-auth-verify` (`0.4.x`).

## Reporting a Vulnerability

Please **do not** report security vulnerabilities through public GitHub issues or pull requests.

Use GitHub's private vulnerability reporting on the repository's **Security** tab (`Security -> Advisories -> Report a vulnerability`), or email `security@nddev.ai` with:

- A clear description of the issue and affected language binding(s) or crate(s)
- Minimal reproduction steps or a failing test vector
- Any relevant version numbers, target platforms, or impact assessment

We aim to acknowledge reports within 48 hours and coordinate a fix and disclosure timeline with you.

## Security Guarantees & Boundaries

- Verification follows [Access Token Contract v3](docs/access-token.md): `EdDSA`/`Ed25519` and `ML-DSA-44`/`ML-DSA-65` (RFC 9964), strict algorithm matching, canonical encodings, and TLS 1.3-only JWKS downloads.
- Never return refusal reasons (`reason` / `reason_name`) to callers; log them internally only.
- Treat `keys_unavailable` / `KEYSET_UNAVAILABLE` as HTTP `503 Service Unavailable`, never `401`.
- Local verification proves token authenticity and validity, not permissions or immediate session revocation.
