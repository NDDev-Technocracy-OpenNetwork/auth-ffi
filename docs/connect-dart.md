# Connecting a Dart Service

This guide shows how to add [`oxi_auth_verify`](../bindings/dart) to a Dart server or CLI tool without compiling Rust, run the example protected service in [`examples/dart/`](../examples/dart), handle hot JWKS key rotation, and check live session revocation.

`oxi_auth_verify` is for servers and tools. Mobile and browser apps should not verify access tokens themselves.

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install the package (one command)

Requires Dart SDK 3.11 or newer. Add `oxi_auth_verify` directly from a release tag (`v0.4.0` or later `v0.4.x`):

```sh
dart pub add 'oxi_auth_verify@{git:{url: https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify, ref: v0.4.0, path: bindings/dart}}'
```

This adds the following entry to `pubspec.yaml`:

```yaml
dependencies:
  oxi_auth_verify:
    git:
      url: https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify
      ref: v0.4.0
      path: bindings/dart
```

## 2. Install the native library

The Dart package loads the prebuilt C library from [oxi-auth-verify Releases](https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases) (0.4.0 or later):

| Platform | Release archive | Shared library file |
| --- | --- | --- |
| Linux x86_64 | `oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu.tar.gz` | `lib/liboxi_auth_verify.so.1` |
| Linux ARM64 | `oxi-auth-verify-v0.4.0-aarch64-unknown-linux-gnu.tar.gz` | `lib/liboxi_auth_verify.so.1` |
| macOS Apple silicon | `oxi-auth-verify-v0.4.0-aarch64-apple-darwin.tar.gz` | `lib/liboxi_auth_verify.1.dylib` |
| Windows x86_64 | `oxi-auth-verify-v0.4.0-x86_64-pc-windows-msvc.zip` | `lib/oxi_auth_verify.dll` |

Example on Linux x86_64:

```sh
curl -fsSLO https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu.tar.gz
tar -xzf oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu.tar.gz
export DIST_DIR="$PWD/oxi-auth-verify-v0.4.0-x86_64-unknown-linux-gnu"
export OXI_AUTH_VERIFY_LIB="$DIST_DIR/lib/liboxi_auth_verify.so.1"
```

When `libraryPath` is omitted from `AuthVerifier.open(policy)`, `oxi_auth_verify` locates the shared library in this order:

1. Explicit `libraryPath:` argument, if passed.
2. `OXI_AUTH_VERIFY_LIB` environment variable, if set and non-empty.
3. Next to the running executable or script (`<dir>/<lib>`, `<dir>/lib/<lib>`, or `<dir>/../lib/<lib>`).
4. The platform library file name via the OS dynamic loader (`LD_LIBRARY_PATH`, `DYLD_LIBRARY_PATH`, `PATH`, or system library directories).

## 3. Configure the HTTPS verifier

Open one `AuthVerifier` per isolate and keep it for the lifetime of the server. `jwks_uri` requires HTTPS with **TLS 1.3**. For a private or test CA, read the PEM file from `AUTH_CA_CERT` and pass it in `tls_ca_pem`:

```dart
import 'dart:convert';
import 'dart:io';

import 'package:oxi_auth_verify/oxi_auth_verify.dart';

final caPem = switch (Platform.environment['AUTH_CA_CERT']) {
  final path? when path.isNotEmpty => File(path).readAsStringSync(),
  _ => null,
};

final verifier = AuthVerifier.open(
  jsonEncode({
    'issuer': Platform.environment['AUTH_ISSUER'],
    'audience': Platform.environment['AUTH_AUDIENCE'],
    'allowed_principal_kinds': ['interactive', 'service'],
    'jwks_uri': Platform.environment['AUTH_JWKS_URL'],
    'tls_ca_pem': ?caPem,
  }),
);
```

Call `verifier.verify(token)` with the access token from the request. On a cold start the first key download may still be in progress. Keep the verifier open for the next request and close it on server shutdown.

```dart
int statusFor(String token) {
  try {
    verifier.verify(token);
    return 200;
  } on TokenRefused {
    return 401;
  } on KeysUnavailable {
    return 503;
  }
}
```

See the [policy reference](../README.md#policy) for optional tenant, place, clock-skew, and refresh settings. Any unknown or `null` field causes `AuthVerifier.open` to throw an `ArgumentError`.

## 4. Run the example protected service

[`examples/dart/bin/protected_service.dart`](../examples/dart/bin/protected_service.dart) is a self-contained `dart:io` `HttpServer` implementing the standard protected-service contract.

### Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `PORT` | No (default `8080`) | TCP port bound on `127.0.0.1:$PORT` |
| `AUTH_ISSUER` | Yes | Expected `iss` claim (exact match) |
| `AUTH_AUDIENCE` | Yes | Expected `aud` claim (exact match) |
| `AUTH_JWKS_URL` | Yes | HTTPS TLS 1.3 URL of the access-token JWKS endpoint |
| `AUTH_CA_CERT` | No | Path to a PEM root CA bundle for HTTPS requests (`jwks_uri` and `AUTH_ME_URL`) |
| `AUTH_ME_URL` | No | Optional `GET` endpoint (e.g. `https://.../v1/auth/me`) checked with the caller's Bearer token to enforce live session revocation |
| `OXI_AUTH_VERIFY_LIB` | No | Path to `liboxi_auth_verify.*` if not placed next to the binary or on the system library path |

### Starting the service

```sh
cd "$DIST_DIR/examples/dart"
dart pub get

PORT=8080 \
AUTH_ISSUER="https://auth.example.test" \
AUTH_AUDIENCE="https://api.example.test" \
AUTH_JWKS_URL="https://127.0.0.1:8443/.well-known/jwks.json" \
AUTH_CA_CERT="/path/to/ca.pem" \
AUTH_ME_URL="https://127.0.0.1:8443/v1/auth/me" \
dart run bin/protected_service.dart
```

To compile a standalone native binary and place the library beside it:

```sh
cd "$DIST_DIR/examples/dart"
dart pub get
mkdir -p build
dart compile exe bin/protected_service.dart -o build/protected_service
cp "$OXI_AUTH_VERIFY_LIB" build/
```

### Endpoints

- `GET /healthz` — returns `200 OK` with plain-text body `ok`.
- `GET /protected` — expects `Authorization: Bearer <token>`:
  - Valid token (and active session when `AUTH_ME_URL` is configured): `200 OK`, `Content-Type: application/json`:
    ```json
    {"sub":"...","tenant_id":"...","place_id":"...","principal_kind":"interactive"}
    ```
  - Missing header, invalid/expired/untrusted token, or revoked session: `401 Unauthorized`, `Content-Type: application/json`:
    ```json
    {"error":"unauthorized"}
    ```
  - No valid JWKS loaded yet or upstream revocation check unreachable: `503 Service Unavailable`.

## 5. Hot key rotation (without restart)

`oxi-auth-verify` keeps the active JWKS in a lock-free atomic snapshot updated by a single background TLS 1.3 thread:

- `verifier.verify(token)` never blocks on network I/O (~0.05 ms per call).
- The background thread periodically refreshes the JWKS with `ETag` / `If-None-Match` (`304 Not Modified`), enforces monotonic `generation` updates, never follows redirects, and keeps the last valid key set if a fetch fails (until `jwks_hard_ttl_secs`).
- When a token arrives with an unknown `kid` (for example right after an issuer rotates signing keys), `verify` throws `TokenRefused` with `reason == 'key_unknown'` and schedules a background refresh (rate-limited by `unknown_kid_refresh_cooldown_secs`, default 30 s).
- In [`examples/dart/lib/protected_service.dart`](../examples/dart/lib/protected_service.dart), an unknown `kid` triggers a coalesced `verifier.refresh()` and briefly retries `verifier.verify(token)` asynchronously so the very first request signed by a newly rotated key succeeds with `200 OK` without restarting the service.

## 6. Checking session revocation

Local JWT verification is offline and cannot observe a logout or revoked session that happened seconds ago.

When `AUTH_ME_URL` is configured, the example service verifies the JWT locally first, then issues `GET $AUTH_ME_URL` with the same `Authorization: Bearer <token>` header using a `dart:io` `HttpClient` configured with `SecurityContext(withTrustedRoots: false)..setTrustedCertificatesBytes(caPemBytes)` whenever `AUTH_CA_CERT` is set:

- `200 OK` — session is active; `/protected` returns `200 OK`.
- `401` or `403` — session was revoked; `/protected` returns `401 Unauthorized`.
- `5xx` or transport error — fail closed with `503 Service Unavailable`.

## 7. Production reminders

- **Never return `TokenRefused.reason` to callers.** Log it internally and reply with a generic `401`.
- **Return `503`, not `401`, on `KeysUnavailable`.** It indicates a key-distribution outage rather than a bad token.
- **One verifier per isolate.** `AuthVerifier` cannot be sent across isolates; open one in each worker isolate and call `close()` on shutdown.
