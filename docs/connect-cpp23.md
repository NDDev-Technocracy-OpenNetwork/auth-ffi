# Connect from C++23

Verify access tokens locally in C++23 using the header-only RAII wrapper `oxi_auth_verify.hpp` (wrapping `oxi_auth_verify.h` and `liboxi_auth_verify.so.1`: Ed25519 and ML-DSA-44/65 with AWS-LC, TLS 1.3 JWKS refresh, zero OpenSSL).

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install from a release (no Rust or repository sources required)

These commands use Linux x86_64. Download and unpack the release archive in your project directory.

```sh
curl -fsSL https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu.tar.gz | tar -xz
```

Archives for `aarch64-unknown-linux-gnu`, `aarch64-apple-darwin`, and `x86_64-pc-windows-msvc`, along with `SHA256SUMS.txt`, are published on [GitHub Releases](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases).

Linux and macOS archives include the POSIX service examples. The Windows ZIP ships the headers, `lib/oxi_auth_verify.dll` and its MSVC import library `lib/oxi_auth_verify.dll.lib`. Use those files with your own Windows service. The example below uses POSIX socket APIs.

The Linux x86_64 archive includes the following files.

```text
oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu/
├── examples/cpp23/
├── include/
│   ├── oxi_auth_verify.h
│   └── oxi_auth_verify.hpp
└── lib/
    ├── liboxi_auth_verify.so -> liboxi_auth_verify.so.1
    └── liboxi_auth_verify.so.1
```

## 2. Compile

Compile the example service ([`examples/cpp23/protected_service.cpp`](../examples/cpp23/protected_service.cpp)) using only `-I"$DIST_DIR/include"` from the unpacked release archive:

```sh
DIST_DIR="$PWD/oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu"

g++ -std=c++23 -Wall -Wextra -Werror -O2 \
  -I"$DIST_DIR/include" \
  "$DIST_DIR/examples/cpp23/protected_service.cpp" \
  -o protected_service \
  -L"$DIST_DIR/lib" -loxi_auth_verify -Wl,-rpath,"$DIST_DIR/lib" -lpthread
```

The bundled Makefile builds the binary in the example directory. Copy it to your project before following the next steps.

```sh
make -C "$DIST_DIR/examples/cpp23" DIST_DIR="$DIST_DIR"
cp "$DIST_DIR/examples/cpp23/protected_service" .
```

Verify that the binary has zero OpenSSL dependencies:

```sh
readelf -d ./protected_service | grep NEEDED
```

On Linux, only `liboxi_auth_verify.so.1`, `libstdc++.so.6`, `libgcc_s.so.1`, and `libc.so.6` are listed (no `libssl` or `libcrypto`).

## 3. Run the protected service

| Variable | Required | Meaning |
| --- | --- | --- |
| `PORT` | Yes | Local TCP port (`127.0.0.1:$PORT`) |
| `AUTH_ISSUER` | Yes | Expected `iss` claim (exact match) |
| `AUTH_AUDIENCE` | Yes | Expected `aud` claim (exact match) |
| `AUTH_JWKS_URL` | Yes | HTTPS TLS 1.3 access-token JWKS URL |
| `AUTH_CA_CERT` | No | Path to a trusted root CA PEM file for HTTPS TLS 1.3 |
| `AUTH_ME_URL` | No | Optional `GET` endpoint checked with `Authorization: Bearer <token>` for live session revocation |

```sh
PORT=8080 \
AUTH_ISSUER="https://issuer.example" \
AUTH_AUDIENCE="https://api.example" \
AUTH_JWKS_URL="https://issuer.example/.well-known/jwks.json" \
AUTH_CA_CERT="/path/to/ca.pem" \
AUTH_ME_URL="https://issuer.example/v1/auth/me" \
./protected_service
```

Omit `AUTH_CA_CERT` when the JWKS server uses a certificate from the system trust store, and omit `AUTH_ME_URL` to run local-only JWT verification.

## 4. Verify live login, revocation, and key rotation

Health check:

```sh
curl -sS http://127.0.0.1:8080/healthz
# ok
```

Without a token or with an invalid token, `/protected` returns `401 Unauthorized`:

```sh
curl -i http://127.0.0.1:8080/protected
# HTTP/1.1 401 Unauthorized
# {"error":"unauthorized"}
```

With a valid access token:

```sh
curl -sS -H "Authorization: Bearer $ACCESS_TOKEN" http://127.0.0.1:8080/protected
# {"sub":"...","tenant_id":"...","place_id":"...","principal_kind":"interactive"}
```

### Live session revocation

When `AUTH_ME_URL` is configured, log out / revoke the session on your auth server and repeat the request with the same access token:

```sh
curl -i -H "Authorization: Bearer $ACCESS_TOKEN" http://127.0.0.1:8080/protected
# HTTP/1.1 401 Unauthorized
# {"error":"unauthorized"}
```

### Hot key rotation without restarting

Rotate the signing key on your auth server (for example by sending `SIGHUP`), mint a new access token with the new `kid`, and call `/protected` without restarting `./protected_service`:

```sh
curl -sS -H "Authorization: Bearer $ROTATED_ACCESS_TOKEN" http://127.0.0.1:8080/protected
# {"sub":"...","tenant_id":"...","place_id":"...","principal_kind":"interactive"}
```

When `Verifier::verify_with_reason` returns `Failure` with `OXI_AUTH_VERIFY_REASON_KEY_UNKNOWN`, the service triggers an asynchronous TLS 1.3 JWKS refresh via `Verifier::refresh()` and re-verifies once the updated keyset is loaded.

### Self-contained end-to-end check

On Linux, use GNU Make, Python 3 and the OpenSSL CLI to test the unpacked archive with no account or live credentials. The test creates temporary keys and a local TLS server, checks valid and invalid tokens, revokes a session and rotates the signing key.

```sh
make -C "$DIST_DIR/examples/cpp23" DIST_DIR="$DIST_DIR" test
```

## Notes

- Log `failure.reason_name()` only on the server; never send refusal reasons to the caller.
- `oxi::auth::verify::Verifier` is move-only RAII and closes its handle cleanly on destruction or `close()`.
- If keys cannot be loaded or have passed their hard TTL (`Status::KeysetUnavailable`), return HTTP `503`, not `401`.
- See [`docs/access-token.md`](access-token.md) for the full access-token contract.
