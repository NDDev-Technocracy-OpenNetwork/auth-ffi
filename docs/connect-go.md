# Connect a Go service

Pure Go 1.27+ access token verifier with zero third-party dependencies. It implements [Access token contract v3](access-token.md), verifies Ed25519 (`EdDSA` / `Ed25519`) and post-quantum `ML-DSA-44` / `ML-DSA-65` (RFC 9964, FIPS 204 via Go's `crypto/mldsa`), validates optional DPoP `cnf.jkt` (RFC 9449), and downloads JWKS over strict TLS 1.3 only.

An accepted token says **who** is calling. Roles, permissions, and immediate session revocation stay in your application and auth service.

For a live request, use a fresh access token from your issuer. The [test vectors](../vectors/README.md) use a fixed `now` for reproducible tests. Their sample tokens can be outside the validity window on a live clock.

## 1. Install

Use Go 1.27 or newer. In a new directory, run `go mod init example.com/protected-service` first. Inside a Go module, install the release with one command.

```sh
go get github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go@v0.4.0
```

Import the package as `authtoken`:

```go
import authtoken "github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go"
```

## 2. Verify tokens

Create one `Verifier` at startup and share it across handlers (it is safe for concurrent use). Point `JWKSURI` at the key set for **access tokens**, never at the key set for ID tokens:

```go
package main

import (
	"errors"
	"log/slog"
	"net/http"
	"strings"

	authtoken "github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go"
)

func newVerifier(issuer, audience, jwksURL string, caPEM *string) (*authtoken.Verifier, error) {
	return authtoken.New(authtoken.Config{
		Issuer:                issuer,
		Audience:              audience,
		AllowedPrincipalKinds: []string{"interactive", "service"},
		JWKSURI:               &jwksURL,
		TLSCAPEM:              caPEM, // nil uses system roots; TLS 1.3 is always enforced
	})
}

func refuse(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write([]byte(body))
}

func protect(verifier *authtoken.Verifier, next func(http.ResponseWriter, *http.Request, *authtoken.Claims)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		headers := r.Header.Values("Authorization")
		if len(headers) != 1 {
			refuse(w, http.StatusUnauthorized, `{"error":"invalid_token"}`)
			return
		}
		token, ok := strings.CutPrefix(headers[0], "Bearer ")
		if !ok || token == "" || strings.ContainsAny(token, " \t\r\n") {
			refuse(w, http.StatusUnauthorized, `{"error":"invalid_token"}`)
			return
		}

		claims, err := verifier.Verify(r.Context(), token)
		if err != nil {
			if errors.Is(err, authtoken.ErrKeysUnavailable) {
				// No usable keys yet; do not tell the caller the token is invalid.
				refuse(w, http.StatusServiceUnavailable, `{"error":"keys_unavailable"}`)
				return
			}
			if refused, ok := errors.AsType[*authtoken.Refused](err); ok {
				// Log the contract reason only; never return it to the caller and never log the token.
				slog.Info("access token refused", "reason", refused.Reason)
			}
			refuse(w, http.StatusUnauthorized, `{"error":"invalid_token"}`)
			return
		}

		next(w, r, claims)
	}
}
```

### Policy settings

You can populate `authtoken.Config` directly or parse it from JSON with `authtoken.ParseConfig`, which rejects unknown fields and `null` values so a typo cannot silently disable a check.

| Field | JSON key | Rule |
|---|---|---|
| `Issuer`, `Audience` | `issuer`, `audience` | Required exact strings |
| `AllowedPrincipalKinds` | `allowed_principal_kinds` | Required non-empty list of `"interactive"` and/or `"service"` |
| `RequiredTenantID` | `required_tenant_id` | Optional lowercase UUID |
| `RequiredPlaceID` | `required_place_id` | Optional lowercase UUID |
| `ClockSkewSecs` | `clock_skew_secs` | `0` to `300`, default `30` |
| `MaxTokenLifetimeSecs` | `max_token_lifetime_secs` | `1` to `3600`, default `3600` |
| `JWKS` or `JWKSURI` | `jwks` / `jwks_uri` | Exactly one; `jwks_uri` must use `https://` (loopback `http://` is permitted for local tests) |
| `TLSCAPEM` | `tls_ca_pem` | Optional PEM-encoded root CA certificate(s) for `jwks_uri` |
| `JWKSRefreshIntervalSecs` | `jwks_refresh_interval_secs` | `1` to `jwks_hard_ttl_secs`, default `min(300, jwks_hard_ttl_secs)` |
| `JWKSHardTTLSecs` | `jwks_hard_ttl_secs` | `1` to `86400`, default `3600` |
| `UnknownKidRefreshCooldownSecs` | `unknown_kid_refresh_cooldown_secs` | `30` to `3600`, default `30` |

### Transport security

HTTPS JWKS downloads enforce `tls.VersionTLS13` (`MinVersion: tls.VersionTLS13`) with Go 1.27's default hybrid post-quantum key exchange (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), refuse TLS 1.2-only servers, reject HTTP redirects, and cap response reads at 256 KiB.

### Returned claims

On success, `*authtoken.Claims` contains the verified contract fields:

- Always present: `Issuer`, `Audience`, `Subject`, `ClientID`, `TokenID`, `TokenUse`, `PrincipalKind`, `TenantID`, `IssuedAt`, `NotBefore`, `ExpiresAt`, `KeyID`, `Scopes` (non-nil slice), `AMR` (non-nil slice).
- Optional pointers (`nil` when absent): `PlaceID`, `SessionID`, `MembershipVer`, `AuthTime`, `CnfJkt` (flattened from `cnf.jkt` when the token carries a valid 43-character canonical base64url SHA-256 DPoP thumbprint).

## 3. Key rotation without restart

`Verifier` updates its key set automatically in the background without restarting your service or blocking requests while usable keys are cached:

- **Proactive refresh:** once cached keys are older than `JWKSRefreshIntervalSecs` (default 300 s), the next `Verify` call serves immediately from cache and launches one background fetch.
- **Unknown `kid` refresh:** if a token references an unknown `kid`, `Verify` refuses that token with `key_unknown` immediately and starts a background refresh at most once per `UnknownKidRefreshCooldownSecs` (default/minimum 30 s).
- **Safe replacement (`S8`):** invalid JSON, broken keys, or a lower `generation` never overwrite the current working key set. Failed fetches back off exponentially (1, 2, 4, 8, 16, then 30 s, plus up to 20% jitter) while cached keys stay usable until `JWKSHardTTLSecs`.

Recommended zero-downtime rotation (works identically for Ed25519-to-Ed25519 and Ed25519-to-ML-DSA-44/65 migration):

1. Publish the new public key (`OKP` or `AKP`) alongside the current key under a new `kid` and bump `generation`.
2. After `JWKSRefreshIntervalSecs`, send a request with a current token to each service to trigger the background fetch. Confirm the new key set has loaded before switching.
3. Switch the issuer to sign new access tokens with the new key. Both old and new tokens verify during the overlap window.
4. Once all tokens signed by the old key have expired, remove the old key from the JWKS and bump `generation` again.

## 4. Session revocation

A signed access token remains cryptographically valid until `exp`, even if the user signed out or was suspended a second ago. When an endpoint needs immediate revocation enforcement:

1. Verify the token locally first with `verifier.Verify(ctx, token)`. This rejects malformed, forged, expired, or wrong-audience requests offline without hitting your auth service.
2. Forward `Authorization: Bearer <token>` in a `GET` request to your auth service's active-session endpoint (`AUTH_ME_URL`) over TLS 1.3 with redirects disabled:
   - `2xx` -> session is active; continue handling the request.
   - `401` / `403` -> session was revoked or account disabled; return HTTP `401` with `{"error":"invalid_token"}`.
   - Network failure or `5xx` -> fail closed with HTTP `503`.

## 5. Runnable example service

The following service and test commands use the full source checkout. Run them from the repository root after setting your issuer, audience and endpoint URLs. For private CAs, set `AUTH_CA_CERT` to a trusted PEM file.

```sh
git clone --depth 1 --branch v0.4.0 https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify.git
cd oxi-auth-verify
```

[`examples/go/`](../examples/go/) is a complete `net/http` mini-service implementing the 6-env contract with local verification, hot JWKS rotation, custom TLS 1.3 CA support, and optional `AUTH_ME_URL` revocation checks.

| Environment variable | Required | Description |
|---|---|---|
| `PORT` | No (default `8080`) | TCP port to listen on |
| `AUTH_ISSUER` | Yes | Exact expected `iss` claim |
| `AUTH_AUDIENCE` | Yes | Exact expected `aud` claim |
| `AUTH_JWKS_URL` | Yes | HTTPS (TLS 1.3) URL of the access token JWKS |
| `AUTH_CA_CERT` | No | Path to a PEM CA file (or inline PEM) trusted for `AUTH_JWKS_URL` and `AUTH_ME_URL` |
| `AUTH_ME_URL` | No | Optional active-session endpoint for live revocation checks |

Endpoints:

- `GET /healthz` -> `200 text/plain` with body `ok`.
- `GET /protected` -> `200 application/json` with `{"sub","tenant_id","place_id","principal_kind"}`, `401 application/json` with `{"error":"invalid_token"}`, or `503 application/json` if keys or `AUTH_ME_URL` are unavailable.

Run the example service:

```sh
PORT=8080 \
AUTH_ISSUER="https://issuer.example" \
AUTH_AUDIENCE="https://api.example" \
AUTH_JWKS_URL="https://issuer.example/.well-known/jwks.json" \
AUTH_ME_URL="https://issuer.example/v1/auth/me" \
  go -C examples/go run .
```

Run the conformance and integration tests:

```sh
(cd bindings/go && go test -race ./... && go vet ./...)
(cd examples/go && go test -race ./... && go vet ./...)
```
