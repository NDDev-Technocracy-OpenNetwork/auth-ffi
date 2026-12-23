# Connect a Python service

`oxi-auth-verify` (module `oxi_auth_verify`, Apache-2.0) verifies access tokens according to the
[access token contract](access-token.md) (version 3):

- **Ed25519** (`EdDSA` / `Ed25519`, `kty: "OKP"`) via PyNaCl (libsodium) with canonical curve-point
  and small-order checks.
- **Post-quantum ML-DSA-44 and ML-DSA-65** (RFC 9964 / FIPS 204, `kty: "AKP"`) implemented in pure
  Python on the standard library (`hashlib.shake_128` / `hashlib.shake_256`).
- **Strict principal kinds:** only `interactive` and `service`.
- **Optional DPoP key confirmation:** `cnf.jkt` (RFC 9449) returned as `claims.cnf_jkt`.
- **Strict TLS 1.3** for all HTTPS JWKS downloads (TLS 1.2 servers are refused), with support for
  custom CA bundles via `ca_cert`, `tls_ca_pem`, or `AUTH_CA_CERT`.

An accepted token says **who** is calling. It does not say what the caller may do, and a stateless
verifier cannot know that the session was revoked a minute ago. Enforce permissions and revocation
in your application (see [Revocation](#revocation)).

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install from a wheel

Use Python 3.13+ and `uv`. In an empty project, run `uv venv --python 3.13` first. Install the release wheel into that environment.

```sh
uv pip install https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi_auth_verify-0.4.0-py3-none-any.whl
```

To test a local build instead, run these commands from the repository root.

```sh
(cd bindings/python && uv build --wheel)
uv pip install ./bindings/python/dist/oxi_auth_verify-0.4.0-py3-none-any.whl
```

Requires Python 3.13 or newer. The only runtime dependency is `pynacl>=1.6.2,<2`.

## 2. Verify tokens

Create one `Verifier` and share it across all threads and async tasks:

```python
import logging
from oxi_auth_verify import KeysUnavailable, Refused, Verifier

log = logging.getLogger(__name__)

verifier = Verifier(
    issuer="https://issuer.example.test",
    audience="https://api.example.test",
    allowed_principal_kinds=["interactive", "service"],
    jwks_uri="https://issuer.example.test/.well-known/jwks.json",
    # Optional custom root CA file (also read automatically from AUTH_CA_CERT):
    # ca_cert="/etc/ssl/certs/auth-ca.pem",
)
```

> **Use the access-token JWKS URL, never the ID-token JWKS URL.** Both sets share the same JSON
> format, so a verifier cannot tell them apart.

Pass the access token from your request to this function. The sample returns only the identity on success.

```python
def authenticate(token: str):
    try:
        claims = verifier.verify(token)
    except Refused as refused:
        log.info("token refused: %s", refused.reason)
        return 401, {"error": "invalid_token"}
    except KeysUnavailable:
        return 503, {"error": "keys_unavailable"}
    return 200, {"sub": claims.sub, "principal_kind": claims.principal_kind}
```

In asynchronous frameworks (FastAPI, Starlette, aiohttp), call `await verifier.verify_async(token)`
so that a cold start never blocks the event loop.

### Settings

Leave out optional settings you do not need (`None` is refused). Unknown settings raise
`ValueError` at startup.

| Setting | Rule |
|---|---|
| `issuer`, `audience` | Required exact strings. |
| `allowed_principal_kinds` | Required non-empty collection of `"interactive"` and/or `"service"`. |
| `required_tenant_id`, `required_place_id` | Optional 36-character lowercase UUIDs. |
| `jwks` or `jwks_uri` | Exactly one: static JWKS JSON text, or an `https://` URL (plain `http://` is allowed on loopback only). |
| `ca_cert` or `tls_ca_pem` | Optional custom CA bundle path (or inline PEM) for `jwks_uri`. If omitted, `AUTH_CA_CERT` from the environment is used when set. |
| `clock_skew_secs` | `0` to `300`, default `30`. |
| `max_token_lifetime_secs` | `1` to `3600`, default `3600`. |
| `jwks_refresh_interval_secs` | `1` to `jwks_hard_ttl_secs`, default `min(300, jwks_hard_ttl_secs)`. |
| `jwks_hard_ttl_secs` | `1` to `86400`, default `3600`. |
| `unknown_kid_refresh_cooldown_secs` | `30` to `3600`, default `30`. |

When extracting the token from HTTP requests, require a single `Authorization` header with a
non-empty `Bearer <token>` value and return HTTP 401 if it is missing, malformed, or duplicated.

## 3. Key rotation without restart

`Verifier` refreshes keys in a background thread without blocking callers while usable keys exist:

- **Scheduled refresh:** once the current key set reaches `jwks_refresh_interval_secs`, the next
  call triggers one background download while continuing to verify against cached keys.
- **Unknown `kid` refresh:** a token with an unseen `kid` is rejected immediately with
  `key_unknown` and triggers at most one background refresh per `unknown_kid_refresh_cooldown_secs`
  (minimum 30 seconds).
- **Generation guard (`S8`):** if the issuer includes a monotonic integer `generation` in the JWKS,
  older or conflicting snapshots are ignored while the current good keys remain active.
- **Failure backoff:** failed downloads back off by 1, 2, 4, 8, 16, then 30 seconds (+ up to 20%
  random jitter) while previously downloaded keys remain valid up to `jwks_hard_ttl_secs`.

For zero-downtime key rotation (including Ed25519 to ML-DSA-44 / ML-DSA-65 migration):

1. Publish the new key alongside the existing key in the JWKS under a new `kid` (incrementing
   `generation` if used).
2. After `jwks_refresh_interval_secs`, verify a current token on each instance to trigger a background refresh. Confirm the new key set has loaded.
3. Switch the issuer to sign new tokens with the new key.
4. Once all tokens signed by the old key have expired, remove the old key from the JWKS.

## 4. Revocation

Local signature verification cannot tell whether a user signed out or an administrator revoked a
session seconds ago. When an endpoint requires immediate revocation checks, pair local
`Verifier.verify(token)` with a call to the auth service's `/me` (or session introspection)
endpoint over TLS 1.3:

1. Verify the token locally first (`Verifier.verify(token)`). Invalid, forged, or expired tokens
   are dropped before touching the auth service.
2. Call `GET $AUTH_ME_URL` with `Authorization: Bearer <token>`, refusing redirects and using the
   same strict TLS 1.3 CA trust (`AUTH_CA_CERT`).
3. Allow the request on `200`, return `401 {"error": "invalid_token"}` on `401`/`403`, and fail
   closed with `503` if the check itself fails.

## 5. Runnable example service

The following service and test commands use the full source checkout. Run them from the repository root after setting your issuer, audience and endpoint URLs. For private CAs, set `AUTH_CA_CERT` to a trusted PEM file.

```sh
git clone --depth 1 --branch v0.4.0 https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify.git
cd oxi-auth-verify
```

[`examples/python/protected_service.py`](../examples/python/protected_service.py) is a minimal
standard-library `http.server` service implementing the 6-environment-variable contract:

| Variable | Required | Purpose |
|---|---|---|
| `PORT` | No (default `8080`) | TCP port to bind on `127.0.0.1`. |
| `AUTH_ISSUER` | Yes | Expected exact `iss` claim. |
| `AUTH_AUDIENCE` | Yes | Expected exact `aud` claim. |
| `AUTH_JWKS_URL` | Yes | Access-token JWKS endpoint (fetched over strict TLS 1.3). |
| `AUTH_CA_CERT` | No | Custom CA certificate file path or inline PEM. |
| `AUTH_ME_URL` | No | Optional endpoint checked with the Bearer token for revocation. |

Endpoints:

- `GET /healthz` -> `200 ok`
- `GET /protected` -> `200 JSON {"sub", "tenant_id", "place_id", "principal_kind"}` or
  `401 JSON {"error": "invalid_token"}` (`503` if keys or `AUTH_ME_URL` are unavailable).

Run it locally:

```sh
PORT=8080 \
AUTH_ISSUER=https://issuer.example.test \
AUTH_AUDIENCE=https://api.example.test \
AUTH_JWKS_URL=https://issuer.example.test/.well-known/jwks.json \
AUTH_ME_URL=https://issuer.example.test/v1/auth/me \
uv run --project bindings/python python examples/python/protected_service.py
```

## 6. Run tests and checks

```sh
cd bindings/python
uv run pytest
uv run ruff check .
uv run ty check
uv build --wheel
cd ../..
```

Run the end-to-end service integration test (local TLS 1.3 JWKS, `AUTH_ME_URL` revocation, hot key
rotation without restart, and TLS 1.2 refusal):

```sh
uv run --project bindings/python pytest examples/python/test_protected_service.py
```
