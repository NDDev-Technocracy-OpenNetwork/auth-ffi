# oxi-auth-verify

Checks access tokens (Ed25519, ML-DSA-44, ML-DSA-65) in Bun 1.5+ and Node 24+ without runtime dependencies.

Implements [Access Token Contract v3](../../docs/access-token.md):

- Ed25519 (`EdDSA` / `Ed25519`) and post-quantum `ML-DSA-44` / `ML-DSA-65` (RFC 9964)
- Optional DPoP key confirmation `cnf.jkt` returned as `cnf_jkt` (RFC 9449)
- Strict JSON validation, non-finite/overflowing number rejection, and monotonic JWKS generation guards
- Strict TLS 1.3 JWKS fetching (`minVersion: "TLSv1.3"`) with optional custom root CA (`tls_ca_pem` or `AUTH_CA_CERT`)

See [`docs/connect-typescript.md`](../../docs/connect-typescript.md) for installation, usage, key rotation, and session revocation checks.
