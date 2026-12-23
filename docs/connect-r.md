# Connecting R services with `oxiauthverify`

Verify `at+jwt` access tokens (Ed25519 and ML-DSA-44/65) locally in R without OpenSSL and without cloning this repository or installing a Rust toolchain.

CI tests `oxiauthverify` on Linux x86_64 (`ubuntu-24.04`) with **R 4.6.2**. You need R 4.x, GNU make, and a C compiler (`gcc`) to compile the small `.Call` shim when installing the source tarball.

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install in one command from a GitHub Release

Each release publishes:

- `oxi-auth-verify-v<version>-<target>.tar.gz` — the compiled `liboxi_auth_verify` shared library and `include/oxi_auth_verify.h`
- `oxiauthverify_<version>.tar.gz` — the R source package built with `R CMD build`
- `SHA256SUMS.txt` — SHA-256 checksums for every release asset

Download the C library archive and R tarball for your release (example for `v0.4.0` on Linux x86_64), verify their checksums, unpack the C library to a permanent directory, and install `oxiauthverify`:

```sh
VERSION=0.4.0
RELEASE="https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v${VERSION}"

curl -fsSLO "${RELEASE}/oxi-auth-verify-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz"
curl -fsSLO "${RELEASE}/oxiauthverify_${VERSION}.tar.gz"
curl -fsSLO "${RELEASE}/SHA256SUMS.txt"
grep -E "oxi-auth-verify-v${VERSION}-x86_64-unknown-linux-gnu\.tar\.gz|oxiauthverify_${VERSION}\.tar\.gz" SHA256SUMS.txt | sha256sum --check

sudo mkdir -p /opt/oxi-auth-verify
sudo tar -xzf "oxi-auth-verify-v${VERSION}-x86_64-unknown-linux-gnu.tar.gz" --strip-components=1 -C /opt/oxi-auth-verify

OXI_AUTH_VERIFY_PREFIX=/opt/oxi-auth-verify R CMD INSTALL "oxiauthverify_${VERSION}.tar.gz"
```

Keep `/opt/oxi-auth-verify` in place: `bindings/r/src/Makevars` embeds an absolute `rpath` pointing to `${OXI_AUTH_VERIFY_PREFIX}/lib` so `library(oxiauthverify)` loads `liboxi_auth_verify.so.1` from that location without changing `LD_LIBRARY_PATH`.

Confirm the installation:

```sh
Rscript -e 'stopifnot(oxiauthverify::oxi_auth_verify_abi_version() == 65538L); cat("oxiauthverify OK\n")'
```

## 2. Load the package and verify tokens

`oxiauthverify` exposes five functions matching the C ABI in [`include/oxi_auth_verify.h`](../include/oxi_auth_verify.h):

| Function | Purpose |
| --- | --- |
| `oxi_auth_verify_abi_version()` | Returns the library ABI version (`65538L` for 1.2). |
| `oxi_auth_verify_open(policy)` | Opens a verifier handle from UTF-8 policy JSON (`character(1)` or `raw`). |
| `oxi_auth_verify_verify(handle, jwt)` | Locally checks a token without network I/O. Returns `list(status, claims, reason)`. |
| `oxi_auth_verify_refresh(handle)` | Enqueues a non-blocking, coalesced background JWKS refresh. |
| `oxi_auth_verify_close(handle)` | Closes the handle and drains background refresh tasks. |

```r
library(oxiauthverify)

policy <- paste0(
  '{',
  '"issuer":"https://issuer.example",',
  '"audience":"https://api.example",',
  '"allowed_principal_kinds":["interactive","service"],',
  '"jwks_uri":"https://issuer.example/.well-known/jwks.json"',
  '}'
)

check_token <- function(policy, token) {
  verifier <- oxi_auth_verify_open(policy)
  on.exit(oxi_auth_verify_close(verifier), add = TRUE)

  res <- oxi_auth_verify_verify(verifier, token)
  if (res$status == 0L) {
    claims_json <- rawToChar(res$claims)
    # Use sub, tenant_id, place_id, principal_kind from claims_json.
  } else if (res$status == 3L) {
    # Key set unavailable (cold start or hard TTL expired): respond HTTP 503.
  } else {
    # Log res$reason internally; never send res$reason back to the caller.
    message("token refused: ", res$reason)
    # Respond HTTP 401 with a generic error body such as {"error":"invalid_token"}.
  }
}

check_token(policy, Sys.getenv("ACCESS_TOKEN"))
```

Set `ACCESS_TOKEN` to a current token. A server should open the verifier once and reuse it across requests. While the initial keys load, report 503 and retry on a subsequent request.

When the JWKS endpoint uses a private test root CA, pass its PEM contents in the policy's `tls_ca_pem` field (JSON-escaped). Keys are always fetched over **TLS 1.3 only** with `rustls` and AWS-LC.

## 3. Run the protected service example

[`examples/r/protected_service.R`](../examples/r/protected_service.R) is a standalone HTTP/1.1 service written in pure base R 4.x (`serverSocket` and `socketAccept`) with zero external CRAN packages.

### Environment variables

| Variable | Required | Description |
| --- | --- | --- |
| `PORT` | No (default `8080`) | TCP port served on `127.0.0.1:$PORT`. |
| `AUTH_ISSUER` | Yes | Expected `iss` claim (exact string match). |
| `AUTH_AUDIENCE` | Yes | Expected `aud` claim (exact string match). |
| `AUTH_JWKS_URL` | Yes | HTTPS TLS 1.3 JWKS URL (for example `https://127.0.0.1:8443/.well-known/jwks.json`). |
| `AUTH_CA_CERT` | No | Path to a trusted root CA PEM file for `AUTH_JWKS_URL` and `AUTH_ME_URL`. |
| `AUTH_ME_URL` | No | Live session endpoint (for example `https://127.0.0.1:8443/v1/auth/me`) checked after local JWT verification. |

### Endpoints

- `GET /healthz` — returns `200 OK` with plain-text body `ok`.
- `GET /protected` — expects `Authorization: Bearer <token>`:
  - Valid token (and live session when `AUTH_ME_URL` is set): returns `200 OK`, `Content-Type: application/json`, and:
    ```json
    {"sub":"...","tenant_id":"...","place_id":"...","principal_kind":"..."}
    ```
    (`place_id` is `null` for a `service` token that omits it).
  - Missing header, invalid/expired/wrong-audience token, or revoked session: returns `401 Unauthorized`, `Content-Type: application/json`, and `{"error":"..."}` without revealing internal verification reasons.

### Starting the service

With `oxiauthverify` installed in your R library:

```sh
PORT=8080 \
AUTH_ISSUER="https://issuer.example" \
AUTH_AUDIENCE="https://api.example" \
AUTH_JWKS_URL="https://127.0.0.1:8443/.well-known/jwks.json" \
AUTH_CA_CERT="/path/to/ca.pem" \
AUTH_ME_URL="https://127.0.0.1:8443/v1/auth/me" \
Rscript /opt/oxi-auth-verify/examples/r/protected_service.R
```

Or from a local checkout after staging `dist/`:

```sh
cargo build --release -p oxi-auth-ffi --locked
./scripts/stage-artifacts.sh release dist
make -C examples/r test
```

Call the running service:

```sh
curl -fsS http://127.0.0.1:8080/healthz
curl -fsS -H "Authorization: Bearer ${ACCESS_TOKEN}" http://127.0.0.1:8080/protected
```

## 4. Key rotation without restart

`liboxi_auth_verify` maintains an atomic in-memory JWKS snapshot and refreshes it in a single library-owned background thread:

- Conditional requests (`If-None-Match` / `ETag`) avoid re-parsing unchanged key sets (`304 Not Modified`).
- Monotonic `generation` checks prevent stale or conflicting JWKS snapshots from replacing a newer key set.
- When a token arrives with an unknown `kid` (for example after rotating signing keys with `SIGHUP`), `oxi_auth_verify_verify()` returns `status = 4L` with `reason = "key_unknown"` and schedules a background refresh.
- [`examples/r/protected_service.R`](../examples/r/protected_service.R) handles `"key_unknown"` by triggering a rate-limited `oxi_auth_verify_refresh(verifier)` and retrying briefly, so requests signed by a newly rotated key succeed without restarting the R process while still bounding refresh traffic against unknown-`kid` floods.

## 5. Checking live session revocation

Local JWT verification proves cryptographic integrity and expiry, but cannot know whether a user logged out a moment ago. Set `AUTH_ME_URL` (for example `https://127.0.0.1:<port>/v1/auth/me`) to combine fast local verification with a live session check:

1. The service verifies the JWT locally first; invalid or expired tokens are rejected immediately without calling `AUTH_ME_URL`.
2. For locally valid tokens, the service sends `GET $AUTH_ME_URL` with `Authorization: Bearer <token>` over TLS 1.3 (passing `--cacert $AUTH_CA_CERT` when set, with redirects disabled and the token passed on stdin so it never appears in process arguments).
3. HTTP `200` allows the request through; HTTP `401` or `403` (for example after `POST /v1/auth/logout`) returns `401 Unauthorized` with `{"error":"session_revoked"}`. Upstream transport failures fail closed with `503 Service Unavailable`.
