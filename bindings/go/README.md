# Go access token verifier (`authtoken`)

Pure Go 1.27+ verifier for [Access token contract v3](../../docs/access-token.md) with zero third-party dependencies.

- Verifies `EdDSA` / `Ed25519` (`OKP`) and post-quantum `ML-DSA-44` / `ML-DSA-65` (`AKP`, RFC 9964 / FIPS 204 via Go stdlib `crypto/mldsa`).
- Validates optional DPoP `cnf.jkt` (RFC 9449) and returns it as `Claims.CnfJkt`.
- Enforces strict TLS 1.3 on HTTPS JWKS downloads with optional custom root CAs (`Config.TLSCAPEM`).
- Tested directly against all official vectors in [`../../vectors/`](../../vectors/README.md).

See [`docs/connect-go.md`](../../docs/connect-go.md) for installation, usage, key rotation, and revocation, and [`examples/go/`](../../examples/go/) for a runnable HTTP service.
