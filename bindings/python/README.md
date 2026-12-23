# oxi-auth-verify

Verifies access tokens signed with Ed25519 (`EdDSA` / `Ed25519`) or post-quantum ML-DSA
(`ML-DSA-44` / `ML-DSA-65`, RFC 9964 / FIPS 204) according to the access token contract
(version 3).

- Pure-Python FIPS 204 ML-DSA-44 and ML-DSA-65 verification built on the standard library
  (`hashlib.shake_128` / `hashlib.shake_256`).
- Ed25519 verification via PyNaCl (libsodium) with strict canonical curve-point and small-order
  key checks.
- Strict TLS 1.3 JWKS background downloader with custom CA support (`ca_cert`, `tls_ca_pem`, or
  `AUTH_CA_CERT`).
- Optional DPoP key confirmation (`cnf.jkt` returned as `claims.cnf_jkt`).

See `docs/connect-python.md` and `docs/access-token.md` for full documentation.
