# Connect a TypeScript service (Bun 1.5+ / Node 24+)

`oxi-auth-verify` checks access tokens in Bun 1.5+ and Node 24+ with zero runtime dependencies. It implements [Access Token Contract v3](access-token.md):

- Ed25519 (`EdDSA` / `Ed25519`) and post-quantum `ML-DSA-44` / `ML-DSA-65` (RFC 9964)
- Strictly `interactive` and `service` principal kinds
- Optional DPoP key confirmation (`cnf.jkt`, RFC 9449) returned as `claims.cnf_jkt`
- Strict TLS 1.3 JWKS downloads (`minVersion: "TLSv1.3"`, preferring `X25519MLKEM768`) with optional custom root CA (`tls_ca_pem` or `AUTH_CA_CERT`)

A verified token answers **who** is calling. It does not check application permissions and cannot tell whether a session was revoked a few seconds ago — see [Revocation](#revocation-auth_me_url) below.

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install from a `.tgz` archive

Run the command for your package manager in your project directory.

```sh
bun add https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi-auth-verify-0.4.0.tgz
```

```sh
npm install https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/releases/download/v0.4.0/oxi-auth-verify-0.4.0.tgz
```

For offline builds, save the archive in your project's `vendor/` directory and use its local path. You can also build the archive from a source checkout.

```sh
(cd bindings/typescript && bun install --frozen-lockfile && bun run build && bun pm pack)
```

## 2. Verify access tokens

Create one `Verifier` for the process. Give it the JWKS address for **access tokens** — never the JWKS address for ID tokens.

```ts
import { KeysUnavailable, Refused, Verifier } from "oxi-auth-verify";

const verifier = new Verifier({
  issuer: process.env.AUTH_ISSUER!,
  audience: process.env.AUTH_AUDIENCE!,
  allowed_principal_kinds: ["interactive", "service"],
  jwks_uri: process.env.AUTH_JWKS_URL!,
  // Optional AUTH_CA_CERT accepts a PEM file path or the PEM itself.
});

async function authenticate(token: string) {
  try {
    const claims = await verifier.verify(token);
    // claims.sub, claims.tenant_id, claims.place_id, claims.principal_kind, claims.cnf_jkt ...
    return { status: 200 as const, claims };
  } catch (error) {
    if (error instanceof KeysUnavailable) {
      // No usable keys yet (or past hard TTL): answer 503, not 401.
      return { status: 503 as const, error: "keys_unavailable" };
    }
    if (error instanceof Refused) {
      // Log error.reason internally; NEVER return it to the sender.
      console.warn("token refused:", error.reason);
      return { status: 401 as const, error: "invalid_token" };
    }
    throw error;
  }
}
```

### Policy settings

Leave out optional settings you do not need — unknown settings, `null`, and `undefined` are refused at startup with `TypeError`.

| Setting | Rule |
|---|---|
| `issuer`, `audience` | Required non-empty exact strings. |
| `allowed_principal_kinds` | Required non-empty list of `"interactive"` and/or `"service"`. |
| `required_tenant_id`, `required_place_id` | Optional lowercase UUIDs. |
| `jwks` or `jwks_uri` | Exactly one. `jwks_uri` must be `https://` (plain `http://` is allowed only on loopback). |
| `tls_ca_pem` | Optional PEM root certificate bundle for `jwks_uri`. If omitted, `AUTH_CA_CERT` (file path or inline PEM) is checked automatically. |
| `clock_skew_secs` | Integer `0..300`, default `30`. |
| `max_token_lifetime_secs` | Integer `1..3600`, default `3600`. |
| `jwks_refresh_interval_secs` | Integer `1..jwks_hard_ttl_secs`, default `min(300, jwks_hard_ttl_secs)`. |
| `jwks_hard_ttl_secs` | Integer `1..86400`, default `3600`. |
| `unknown_kid_refresh_cooldown_secs` | Integer `30..3600`, default `30`. |

When reading HTTP `Authorization` headers, require a single `Authorization` header with a non-empty `Bearer <token>` value and return HTTP `401` if the header is missing, empty, or duplicated.

## 3. Key rotation without restarts

`Verifier` rotates keys automatically without restarting the service:

1. **Background refresh:** Once the cached JWKS is older than `jwks_refresh_interval_secs` (default 5 minutes), incoming calls keep verifying against the cached keys immediately while one background TLS 1.3 fetch updates the set.
2. **Unknown `kid` trigger:** When a token arrives signed by a newly published `kid`, the immediate request fails with `Refused("key_unknown")` and triggers at most one background refresh per `unknown_kid_refresh_cooldown_secs` (default 30 seconds). Once the download completes, subsequent requests verify with the new key.
3. **Rollback protection (`S8`):** If the JWKS carries a `generation` integer, an older or conflicting set is refused and the active key set stays in place.
4. **Ed25519 to ML-DSA migration:** Publish the new `kty: "AKP"` (`ML-DSA-44` or `ML-DSA-65`) key alongside the existing `OKP` Ed25519 key under a new `kid`, wait for caches to refresh, switch signing to the new key, and retire the old key once its tokens expire.

## 4. Revocation (`AUTH_ME_URL`)

Access tokens are self-contained and remain cryptographically valid until `exp`. For endpoints where immediate logout, account suspension, or session revocation matters, check the auth service's `/me` endpoint **after** local verification succeeds:

1. Verify the token locally with `verifier.verify(token)`. Invalid, expired, or forged tokens fail locally with HTTP `401` without ever hitting the auth service.
2. Send `GET $AUTH_ME_URL` over TLS 1.3 with `Authorization: Bearer <token>` (using the same custom CA from `AUTH_CA_CERT` if configured).
3. Accept on `2xx`, return HTTP `401 {"error":"invalid_token"}` on `401`/`403`, and fail closed with HTTP `503 {"error":"auth_unavailable"}` on timeouts or `5xx` errors.

## 5. Runnable 6-env example service

[`examples/typescript/protected_service.ts`](../examples/typescript/protected_service.ts) implements the standard 6-variable contract (`PORT`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_JWKS_URL`, optional `AUTH_CA_CERT`, optional `AUTH_ME_URL`) exposing `GET /healthz` and `GET /protected`:

```sh
PORT=8080 \
AUTH_ISSUER="https://auth.example.test" \
AUTH_AUDIENCE="https://api.example.test" \
AUTH_JWKS_URL="https://auth.example.test/.well-known/jwks.json" \
AUTH_CA_CERT="/etc/ssl/certs/auth-ca.pem" \
AUTH_ME_URL="https://auth.example.test/me" \
bun run examples/typescript/protected_service.ts
```

Run its integration test suite (covering local TLS 1.3 JWKS, `AUTH_CA_CERT`, `AUTH_ME_URL` revocation, hot Ed25519-to-ML-DSA-65 rotation without restart, and TLS 1.2 refusal):

```sh
bun test examples/typescript/service.test.ts
# or with Node 24:
node --test examples/typescript/service.test.ts
```
