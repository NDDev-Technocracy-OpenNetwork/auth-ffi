package main

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/tls"
	"encoding/base64"
	"encoding/json/v2"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	testIssuer   = "https://issuer.example.test"
	testAudience = "https://api.example.test"
	testTenantID = "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"
	testPlaceID  = "3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01"
	testSubject  = "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01"
)

func b64url(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

func signEd25519(t *testing.T, priv ed25519.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := `{"alg":"EdDSA","typ":"at+jwt","kid":"` + kid + `"}`
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64url([]byte(header)) + "." + b64url(payload)
	sig := ed25519.Sign(priv, []byte(input))
	return input + "." + b64url(sig)
}

func signMLDSA65(t *testing.T, priv *mldsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	header := `{"alg":"ML-DSA-65","typ":"at+jwt","kid":"` + kid + `"}`
	payload, err := json.Marshal(claims)
	if err != nil {
		t.Fatal(err)
	}
	input := b64url([]byte(header)) + "." + b64url(payload)
	sig, err := priv.SignDeterministic([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + b64url(sig)
}

func personClaims(jti string, now int64) map[string]any {
	return map[string]any{
		"iss":            testIssuer,
		"aud":            testAudience,
		"sub":            testSubject,
		"client_id":      "web",
		"jti":            jti,
		"token_use":      "access",
		"principal_kind": "interactive",
		"tenant_id":      testTenantID,
		"place_id":       testPlaceID,
		"sid":            "session-1",
		"membership_ver": 1,
		"auth_time":      now - 60,
		"iat":            now - 10,
		"nbf":            now - 10,
		"exp":            now + 600,
	}
}

func serviceClaims(jti string, now int64) map[string]any {
	return map[string]any{
		"iss":            testIssuer,
		"aud":            testAudience,
		"sub":            "service:worker",
		"client_id":      "worker",
		"jti":            jti,
		"token_use":      "access",
		"principal_kind": "service",
		"tenant_id":      testTenantID,
		"scopes":         []string{"metrics:read"},
		"iat":            now - 10,
		"nbf":            now - 10,
		"exp":            now + 600,
	}
}

func writeCertFile(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	pemBytes := pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	})
	path := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(path, pemBytes, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func doRequest(t *testing.T, client *http.Client, url string, authHeaders ...string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, h := range authHeaders {
		req.Header.Add("Authorization", h)
	}
	resp, err := client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, body
}

func TestIntegrationTLS13RevocationAndHotKeyRotation(t *testing.T) {
	// Generate key 1 (Ed25519) and key 2 (ML-DSA-65).
	edSeed := make([]byte, ed25519.SeedSize)
	for i := range edSeed {
		edSeed[i] = byte(i + 1)
	}
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)

	mlPriv, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	mlPub := mlPriv.PublicKey().Bytes()

	edJWK := `{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","key_ops":["verify"],"kid":"ed-1","x":"` + b64url(edPub) + `"}`
	mlJWK := `{"kty":"AKP","alg":"ML-DSA-65","use":"sig","key_ops":["verify"],"kid":"mldsa65-2","pub":"` + b64url(mlPub) + `"}`

	var (
		mu          sync.Mutex
		currentJWKS = `{"generation":1,"keys":[` + edJWK + `]}`
		revoked     = map[string]bool{}
	)

	authMux := http.NewServeMux()
	authMux.HandleFunc("GET /.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}
		mu.Lock()
		body := currentJWKS
		mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(body))
	})
	authMux.HandleFunc("GET /v1/auth/me", func(w http.ResponseWriter, r *http.Request) {
		if r.TLS == nil || r.TLS.Version != tls.VersionTLS13 {
			w.WriteHeader(http.StatusUpgradeRequired)
			return
		}
		tok, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
		if !ok || tok == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		mu.Lock()
		isRevoked := revoked[tok]
		mu.Unlock()
		if isRevoked {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"error":"session_revoked"}`))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"active":true}`))
	})

	authServer := httptest.NewUnstartedServer(authMux)
	authServer.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	authServer.StartTLS()
	defer authServer.Close()

	caPath := writeCertFile(t, authServer)

	env := map[string]string{
		"PORT":          "0",
		"AUTH_ISSUER":   testIssuer,
		"AUTH_AUDIENCE": testAudience,
		"AUTH_JWKS_URL": authServer.URL + "/.well-known/jwks.json",
		"AUTH_CA_CERT":  caPath,
		"AUTH_ME_URL":   authServer.URL + "/v1/auth/me",
	}
	cfg, err := configFromEnv(func(k string) string { return env[k] })
	if err != nil {
		t.Fatal(err)
	}
	refreshSecs := int64(1)
	cfg.jwksRefreshIntervalSecs = &refreshSecs

	svc, err := newService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(svc)
	defer app.Close()

	client := app.Client()

	// 1. Health check.
	status, body := doRequest(t, client, app.URL+"/healthz")
	if status != http.StatusOK || string(body) != "ok" {
		t.Fatalf("/healthz: status=%d body=%q, want 200 ok", status, body)
	}

	// 2. Missing, duplicate, and invalid Authorization headers return 401 JSON {error}.
	for _, headers := range [][]string{
		nil,
		{"Basic abc"},
		{"Bearer "},
		{"Bearer a.b.c"},
		{"Bearer tok1", "Bearer tok2"},
	} {
		status, body := doRequest(t, client, app.URL+"/protected", headers...)
		if status != http.StatusUnauthorized {
			t.Fatalf("headers %v: status=%d body=%s, want 401", headers, status, body)
		}
		var errBody errorResponse
		if err := json.Unmarshal(body, &errBody); err != nil || errBody.Error != "invalid_token" {
			t.Fatalf("headers %v: unexpected body %s", headers, body)
		}
	}

	now := time.Now().Unix()
	edPersonToken := signEd25519(t, edPriv, "ed-1", personClaims("jti-ed-person-1", now))
	edServiceToken := signEd25519(t, edPriv, "ed-1", serviceClaims("jti-ed-service-1", now))
	mlPersonToken := signMLDSA65(t, mlPriv, "mldsa65-2", personClaims("jti-ml-person-2", now))

	// 3. Valid interactive token (Ed25519) -> 200 with exact caller fields.
	status, body = doRequest(t, client, app.URL+"/protected", "Bearer "+edPersonToken)
	if status != http.StatusOK {
		t.Fatalf("ed25519 interactive: status=%d body=%s", status, body)
	}
	var got protectedResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("unmarshal response: %v (%s)", err, body)
	}
	if got.Sub != testSubject || got.TenantID != testTenantID || got.PlaceID == nil || *got.PlaceID != testPlaceID || got.PrincipalKind != "interactive" {
		t.Fatalf("unexpected caller response: %+v", got)
	}

	// 4. Valid service token without place_id -> 200 with null place_id.
	status, body = doRequest(t, client, app.URL+"/protected", "Bearer "+edServiceToken)
	if status != http.StatusOK {
		t.Fatalf("ed25519 service: status=%d body=%s", status, body)
	}
	var gotSvc protectedResponse
	if err := json.Unmarshal(body, &gotSvc); err != nil {
		t.Fatalf("unmarshal service response: %v (%s)", err, body)
	}
	if gotSvc.Sub != "service:worker" || gotSvc.TenantID != testTenantID || gotSvc.PlaceID != nil || gotSvc.PrincipalKind != "service" {
		t.Fatalf("unexpected service response: %+v", gotSvc)
	}

	// 5. Revocation via AUTH_ME_URL immediately invalidates a cryptographically valid token.
	mu.Lock()
	revoked[edPersonToken] = true
	mu.Unlock()
	status, body = doRequest(t, client, app.URL+"/protected", "Bearer "+edPersonToken)
	if status != http.StatusUnauthorized {
		t.Fatalf("revoked token: status=%d body=%s, want 401", status, body)
	}
	var revokedErr errorResponse
	if err := json.Unmarshal(body, &revokedErr); err != nil || revokedErr.Error != "invalid_token" {
		t.Fatalf("revoked token body: %s", body)
	}

	// 6. Before rotation, ML-DSA-65 token (kid mldsa65-2) is refused.
	status, _ = doRequest(t, client, app.URL+"/protected", "Bearer "+mlPersonToken)
	if status != http.StatusUnauthorized {
		t.Fatalf("unrotated mldsa65 token: status=%d, want 401", status)
	}

	// 7. Hot key rotation phase 1 (overlap): publish Ed25519 + ML-DSA-65 at generation 2 without restart.
	mu.Lock()
	currentJWKS = `{"generation":2,"keys":[` + edJWK + `,` + mlJWK + `]}`
	mu.Unlock()

	deadline := time.Now().Add(4 * time.Second)
	for {
		status, body = doRequest(t, client, app.URL+"/protected", "Bearer "+mlPersonToken)
		if status == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("hot rotation to ML-DSA-65 did not take effect: status=%d body=%s", status, body)
		}
		time.Sleep(150 * time.Millisecond)
	}
	var gotML protectedResponse
	if err := json.Unmarshal(body, &gotML); err != nil || gotML.Sub != testSubject || gotML.PrincipalKind != "interactive" {
		t.Fatalf("unexpected ML-DSA-65 response: %s", body)
	}
	// Old Ed25519 key still works during overlap.
	status, body = doRequest(t, client, app.URL+"/protected", "Bearer "+edServiceToken)
	if status != http.StatusOK {
		t.Fatalf("overlap ed25519 token failed: status=%d body=%s", status, body)
	}

	// 8. Hot key rotation phase 2 (cutover): retire Ed25519 key at generation 3 without restart.
	mu.Lock()
	currentJWKS = `{"generation":3,"keys":[` + mlJWK + `]}`
	mu.Unlock()

	deadline = time.Now().Add(4 * time.Second)
	for {
		// Trigger proactive refresh on expired refresh interval and verify ed-1 is retired.
		_, _ = doRequest(t, client, app.URL+"/protected", "Bearer "+mlPersonToken)
		status, _ = doRequest(t, client, app.URL+"/protected", "Bearer "+edServiceToken)
		if status == http.StatusUnauthorized {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("retired Ed25519 key was not dropped after cutover: status=%d", status)
		}
		time.Sleep(150 * time.Millisecond)
	}
	// ML-DSA-65 key continues working after cutover.
	status, body = doRequest(t, client, app.URL+"/protected", "Bearer "+mlPersonToken)
	if status != http.StatusOK {
		t.Fatalf("cutover ML-DSA-65 token failed: status=%d body=%s", status, body)
	}
}

func TestWithoutMeURLAndRejectsTLS12(t *testing.T) {
	edSeed := make([]byte, ed25519.SeedSize)
	edPriv := ed25519.NewKeyFromSeed(edSeed)
	edPub := edPriv.Public().(ed25519.PublicKey)
	jwks := `{"keys":[{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","key_ops":["verify"],"kid":"ed-1","x":"` + b64url(edPub) + `"}]}`

	// TLS 1.3 JWKS server without AUTH_ME_URL.
	tls13Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(jwks))
	}))
	tls13Srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	tls13Srv.StartTLS()
	defer tls13Srv.Close()

	cfg, err := configFromEnv(func(k string) string {
		return map[string]string{
			"AUTH_ISSUER":   testIssuer,
			"AUTH_AUDIENCE": testAudience,
			"AUTH_JWKS_URL": tls13Srv.URL,
			"AUTH_CA_CERT":  writeCertFile(t, tls13Srv),
		}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	svc, err := newService(cfg)
	if err != nil {
		t.Fatal(err)
	}
	app := httptest.NewServer(svc)
	defer app.Close()

	tok := signEd25519(t, edPriv, "ed-1", personClaims("jti-no-me", time.Now().Unix()))
	status, body := doRequest(t, app.Client(), app.URL+"/protected", "Bearer "+tok)
	if status != http.StatusOK {
		t.Fatalf("without AUTH_ME_URL: status=%d body=%s", status, body)
	}

	// TLS 1.2-only JWKS server must fail closed with 503 keys_unavailable.
	tls12Srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(jwks))
	}))
	tls12Srv.TLS = &tls.Config{MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS12}
	tls12Srv.StartTLS()
	defer tls12Srv.Close()

	cfg12, err := configFromEnv(func(k string) string {
		return map[string]string{
			"AUTH_ISSUER":   testIssuer,
			"AUTH_AUDIENCE": testAudience,
			"AUTH_JWKS_URL": tls12Srv.URL,
			"AUTH_CA_CERT":  writeCertFile(t, tls12Srv),
		}[k]
	})
	if err != nil {
		t.Fatal(err)
	}
	svc12, err := newService(cfg12)
	if err != nil {
		t.Fatal(err)
	}
	app12 := httptest.NewServer(svc12)
	defer app12.Close()

	status, body = doRequest(t, app12.Client(), app12.URL+"/protected", "Bearer "+tok)
	if status != http.StatusServiceUnavailable {
		t.Fatalf("TLS 1.2 JWKS server: status=%d body=%s, want 503", status, body)
	}
}
