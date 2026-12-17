# NDDev Auth v1 Conformance Corpus

Deterministic, non-sensitive synthetic Ed25519 (`EdDSA`) `at+jwt` + JWKS test vectors shared across all verifier implementations and native bindings (Rust, TypeScript/Bun, Python, Dart, Go, C23, C++23, R, Mojo).

## Files

- `synthetic_test_keys.json` — Fixed synthetic Ed25519 test-only seeds (`k1`, `k2`, `k-unknown`). Never real secrets.
- `jwks_primary.json` — Valid RFC 8037 OKP/Ed25519 JWKS (`generation: 1`, key `k1`).
- `jwks_rotated.json` — Valid rotated JWKS (`generation: 2`, keys `k1` + `k2` N+1 overlap).
- `jwks_invalid.json` — 12 negative JWKS cases (empty keys, duplicate `kid`, private `d` field, weak small-order point, `Ed448`, wrong `kty`/`alg`/`use`/`key_ops`, duplicate JSON key, non-canonical base64url padding, wrong `x` length).
- `tokens.json` — 40 positive and negative JWT vectors evaluated at `reference_time_unix = 1800000000` with `issuer = "https://issuer.example.test"`, `audience = "https://api.example.test"`, `clock_skew_secs = 30`, `max_token_lifetime_secs = 3600`.

## Regenerating

```sh
cargo run -p nddev-auth-verifier-core --example generate_vectors
```

To mint live-timestamped vectors for wall-clock C-ABI smoke tests:

```sh
cargo run -p nddev-auth-verifier-core --example generate_vectors -- --live /tmp/live_vectors.json
```
