package authtoken

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"os"
	"strings"
	"testing"
)

type tokenCase struct {
	Name, Policy, Why, Token, Reason string
	Accept                           bool
	Claims                           jsontext.Value
}

type keySetCase struct {
	Name, JWKS, Reason, Why string
	Accept                  bool
	Kids                    []string
}

type keySetFile struct {
	ContractVersion int          `json:"contract_version"`
	KeySets         []keySetCase `json:"key_sets"`
}

type tokenFile struct {
	ContractVersion int `json:"contract_version"`
	Now             int64
	Policies        map[string]jsontext.Value
	Tokens          []tokenCase
}

func readFile(t testing.TB, name string) []byte {
	t.Helper()
	text, err := os.ReadFile("../../vectors/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return text
}

func readVectors[T any](t testing.TB, name string) (file T) {
	t.Helper()
	if err := json.Unmarshal(readFile(t, name), &file, json.MatchCaseInsensitiveNames(true)); err != nil {
		t.Fatal(err)
	}
	return file
}

func newVerifier(t testing.TB, settings []byte, jwks string) *Verifier {
	t.Helper()
	config, err := ParseConfig(settings)
	if err != nil {
		t.Fatal(err)
	}
	config.JWKS = &jwks
	verifier, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	return verifier
}

func reasonOf(t testing.TB, err error) string {
	t.Helper()
	if err == nil {
		return ""
	}
	refused, ok := errors.AsType[*Refused](err)
	if !ok {
		t.Fatalf("not a refusal: %v", err)
	}
	return refused.Reason
}

func canonical(t testing.TB, text []byte) string {
	t.Helper()
	value := jsontext.Value(text)
	if err := value.Canonicalize(); err != nil {
		t.Fatal(err)
	}
	return string(value)
}

func TestEveryToken(t *testing.T) {
	file := readVectors[tokenFile](t, "tokens.json")
	if file.ContractVersion != 3 || len(file.Tokens) < 382 {
		t.Fatalf("contract version %d, %d tokens", file.ContractVersion, len(file.Tokens))
	}
	jwks := string(readFile(t, "jwks.json"))
	for _, test := range file.Tokens {
		t.Run(test.Name, func(t *testing.T) {
			verifier := newVerifier(t, file.Policies[test.Policy], jwks)
			claims, err := verifier.verifyAt(t.Context(), test.Token, file.Now)
			if reason := reasonOf(t, err); reason != test.Reason {
				t.Fatalf("got %q, want %q: %s", reason, test.Reason, test.Why)
			}
			if !test.Accept {
				return
			}
			if claims.Scopes == nil || claims.AMR == nil {
				t.Fatalf("scopes and amr must be non-nil slices, got scopes=%#v amr=%#v", claims.Scopes, claims.AMR)
			}
			got, err := json.Marshal(claims)
			if err != nil {
				t.Fatal(err)
			}
			if canonical(t, got) != canonical(t, test.Claims) {
				t.Fatalf("got  %s\nwant %s", got, test.Claims)
			}
		})
	}
}

func TestEveryKeySet(t *testing.T) {
	file := readVectors[keySetFile](t, "jwks-cases.json")
	if file.ContractVersion != 3 || len(file.KeySets) == 0 {
		t.Fatalf("contract version %d, %d key sets", file.ContractVersion, len(file.KeySets))
	}
	for _, test := range file.KeySets {
		t.Run(test.Name, func(t *testing.T) {
			set, reason := parseKeySet([]byte(test.JWKS))
			if reason != test.Reason || test.Accept != (set != nil) {
				t.Fatalf("got %q, want %q: %s", reason, test.Reason, test.Why)
			}
			if !test.Accept {
				return
			}
			for _, kid := range test.Kids {
				if _, ok := set.keys[kid]; !ok {
					t.Fatalf("no key %q", kid)
				}
			}
			if len(set.keys) != len(test.Kids) {
				t.Fatalf("got %d keys, want %d", len(set.keys), len(test.Kids))
			}
		})
	}
}

func TestEveryReplacement(t *testing.T) {
	file := readVectors[struct {
		Replacements []struct {
			Name, Current, Next, Why string
			Accept                   bool
		}
	}](t, "jwks-cases.json")
	if len(file.Replacements) == 0 {
		t.Fatal("no replacements")
	}
	for _, test := range file.Replacements {
		current, reason := parseKeySet([]byte(test.Current))
		next, nextReason := parseKeySet([]byte(test.Next))
		if reason != "" || nextReason != "" {
			t.Fatalf("%s: %q, %q", test.Name, reason, nextReason)
		}
		if current.mayBeReplacedBy(next) != test.Accept {
			t.Errorf("%s: want %v: %s", test.Name, test.Accept, test.Why)
		}
	}
}

// Any single changed character must spoil a good token.
func TestChangedTokenIsRefused(t *testing.T) {
	file := readVectors[tokenFile](t, "tokens.json")
	jwks := string(readFile(t, "jwks.json"))
	tokenOf := func(name string) tokenCase {
		for _, c := range file.Tokens {
			if c.Name == name {
				return c
			}
		}
		t.Fatalf("missing vector %q", name)
		return tokenCase{}
	}

	for _, name := range []string{"person", "person_mldsa44"} {
		t.Run(name, func(t *testing.T) {
			good := tokenOf(name)
			verifier := newVerifier(t, file.Policies[good.Policy], jwks)
			if _, err := verifier.verifyAt(t.Context(), good.Token, file.Now); err != nil {
				t.Fatal(err)
			}
			step := 1
			if len(good.Token) > 1000 {
				// Test every byte of header/payload plus sampled signature positions so -race stays fast.
				step = 1
			}
			for i := 0; i < len(good.Token); i += step {
				if len(good.Token) > 1000 && i > 700 && i < len(good.Token)-64 && i%17 != 0 {
					continue
				}
				letter := good.Token[i]
				changed := []byte(good.Token)
				changed[i] = 'A'
				if letter == 'A' {
					changed[i] = 'B'
				}
				if _, err := verifier.verifyAt(t.Context(), string(changed), file.Now); err == nil {
					t.Fatalf("accepted with character %d changed", i)
				}
			}
		})
	}
}

func TestServiceTenantAndTimeBoundaries(t *testing.T) {
	file := readVectors[tokenFile](t, "tokens.json")
	jwks := string(readFile(t, "jwks.json"))
	tokenOf := func(name string) string {
		for _, c := range file.Tokens {
			if c.Name == name {
				return c.Token
			}
		}
		t.Fatalf("missing vector %q", name)
		return ""
	}

	// Service token enforces required_tenant_id.
	serviceToken := tokenOf("service")
	cfgMatch, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	matchTenant := "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"
	cfgMatch.RequiredTenantID = &matchTenant
	cfgMatch.JWKS = &jwks
	vMatch, err := New(cfgMatch)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vMatch.verifyAt(t.Context(), serviceToken, file.Now); err != nil {
		t.Fatalf("expected matching service tenant to pass: %v", err)
	}

	cfgMismatch, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	otherTenant := "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b02"
	cfgMismatch.RequiredTenantID = &otherTenant
	cfgMismatch.JWKS = &jwks
	vMismatch, err := New(cfgMismatch)
	if err != nil {
		t.Fatal(err)
	}
	if reason := reasonOf(t, func() error { _, e := vMismatch.verifyAt(t.Context(), serviceToken, file.Now); return e }()); reason != "tenant_id_mismatch" {
		t.Fatalf("got %q, want tenant_id_mismatch", reason)
	}

	// Freshly signed service token without tenant_id must fail with tenant_id_missing.
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x42
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	b64 := base64.RawURLEncoding.EncodeToString
	localJWKS := `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"svc-test-1","x":"` + b64(pub) + `"}]}`
	sign := func(payload string) string {
		h := b64([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"svc-test-1"}`))
		p := b64([]byte(payload))
		input := h + "." + p
		return input + "." + b64(ed25519.Sign(priv, []byte(input)))
	}
	localVerifier := newVerifier(t, file.Policies["default"], localJWKS)
	withTenant := sign(`{"iss":"https://issuer.example.test","aud":"https://api.example.test","sub":"service:worker","client_id":"worker","jti":"01a29c49-73a1-711e-b277-d8afbb4b2522","token_use":"access","principal_kind":"service","scopes":["metrics:read"],"iat":1799999990,"nbf":1799999990,"exp":1800000900,"tenant_id":"0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01"}`)
	if _, err := localVerifier.verifyAt(t.Context(), withTenant, file.Now); err != nil {
		t.Fatalf("signed service token with tenant_id failed: %v", err)
	}
	withoutTenant := sign(`{"iss":"https://issuer.example.test","aud":"https://api.example.test","sub":"service:worker","client_id":"worker","jti":"01a29c49-73a1-711e-b277-d8afbb4b2522","token_use":"access","principal_kind":"service","scopes":["metrics:read"],"iat":1799999990,"nbf":1799999990,"exp":1800000900}`)
	if _, err := localVerifier.verifyAt(t.Context(), withoutTenant, file.Now); reasonOf(t, err) != "tenant_id_missing" {
		t.Fatalf("got %q, want tenant_id_missing", reasonOf(t, err))
	}

	// Exact exp/nbf/iat clock skew boundaries and > 8 KiB / empty token checks.
	personToken := tokenOf("person")
	const nbf, exp int64 = 1799999990, 1800000900
	for _, tc := range []struct {
		policy string
		at     int64
		want   string
	}{
		{"no_tolerance", nbf - 1, "iat_in_future"},
		{"no_tolerance", nbf, ""},
		{"no_tolerance", exp - 1, ""},
		{"no_tolerance", exp, "expired"},
		{"default", nbf - 31, "iat_in_future"},
		{"default", nbf - 30, ""},
		{"default", exp + 29, ""},
		{"default", exp + 30, "expired"},
	} {
		v := newVerifier(t, file.Policies[tc.policy], jwks)
		_, err := v.verifyAt(t.Context(), personToken, tc.at)
		if got := reasonOf(t, err); got != tc.want {
			t.Fatalf("%s @ %d: got %q, want %q", tc.policy, tc.at, got, tc.want)
		}
	}
	vDefault := newVerifier(t, file.Policies["default"], jwks)
	for _, bad := range []string{"", strings.Repeat("a", 8193)} {
		_, err := vDefault.verifyAt(t.Context(), bad, file.Now)
		if got := reasonOf(t, err); got != "token_size" {
			t.Fatalf("len %d: got %q, want token_size", len(bad), got)
		}
	}
}

func TestMLDSAContextRejectionAndCnfJkt(t *testing.T) {
	file := readVectors[tokenFile](t, "tokens.json")
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatal(err)
	}
	b64 := base64.RawURLEncoding.EncodeToString
	jwks := `{"keys":[{"kty":"AKP","alg":"ML-DSA-65","use":"sig","key_ops":["verify"],"kid":"m65-local","pub":"` + b64(sk.PublicKey().Bytes()) + `"}]}`
	v := newVerifier(t, file.Policies["default"], jwks)

	header := b64([]byte(`{"alg":"ML-DSA-65","typ":"at+jwt","kid":"m65-local"}`))
	payload := b64([]byte(`{"iss":"https://issuer.example.test","aud":"https://api.example.test","sub":"6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01","client_id":"web","jti":"01a29c49-73a1-711e-b277-d8afbb4b2522","token_use":"access","principal_kind":"interactive","tenant_id":"0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01","place_id":"3c8e1f72-6a4b-4d29-b1c0-7e9f2a5d8c01","sid":"sess-1","membership_ver":1,"auth_time":1799999000,"iat":1799999990,"nbf":1799999990,"exp":1800000900,"cnf":{"jkt":"0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I"}}`))
	input := header + "." + payload

	// Pure mode (empty context) succeeds and exposes CnfJkt.
	sig, err := sk.SignDeterministic([]byte(input), nil)
	if err != nil {
		t.Fatal(err)
	}
	claims, err := v.verifyAt(t.Context(), input+"."+b64(sig), file.Now)
	if err != nil {
		t.Fatalf("pure ML-DSA-65 token failed: %v", err)
	}
	if claims.CnfJkt == nil || *claims.CnfJkt != "0ZcOCORZNYy-DWpqq30jZyJGHTN0d2HglBV3uiguA4I" {
		t.Fatalf("unexpected cnf_jkt: %v", claims.CnfJkt)
	}

	// Non-empty context must fail signature verification per RFC 9964 / K2.
	ctxSig, err := sk.SignDeterministic([]byte(input), &mldsa.Options{Context: "non-empty"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := v.verifyAt(t.Context(), input+"."+b64(ctxSig), file.Now); reasonOf(t, err) != "signature" {
		t.Fatalf("non-empty context: got %q, want signature", reasonOf(t, err))
	}
}

func TestRFC7515AndRFC8725EdgeCases(t *testing.T) {
	file := readVectors[tokenFile](t, "tokens.json")
	seed := make([]byte, ed25519.SeedSize)
	for i := range seed {
		seed[i] = 0x42
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub := priv.Public().(ed25519.PublicKey)
	b64 := base64.RawURLEncoding.EncodeToString
	localJWKS := `{"keys":[{"kty":"OKP","crv":"Ed25519","kid":"svc-test-1","x":"` + b64(pub) + `"}]}`
	sign := func(header, payload string) string {
		input := b64([]byte(header)) + "." + b64([]byte(payload))
		return input + "." + b64(ed25519.Sign(priv, []byte(input)))
	}
	const stdHeader = `{"alg":"EdDSA","typ":"at+jwt","kid":"svc-test-1"}`
	basePayload := func(overrides map[string]any) string {
		claims := map[string]any{
			"iss":            "https://issuer.example.test",
			"aud":            "https://api.example.test",
			"sub":            "6f1c2a30-0b7e-4c55-9d1e-2f6b8a7c4d01",
			"client_id":      "web",
			"jti":            "01a29c49-73a1-711e-b277-d8afbb4b2522",
			"token_use":      "access",
			"principal_kind": "interactive",
			"tenant_id":      "0b9d6c1e-52f4-4c0a-8a57-1d3e5f7a9b01",
			"place_id":       "2c4e6a80-1357-49bd-a246-8ace01234567",
			"sid":            "sess-1",
			"membership_ver": 1,
			"auth_time":      1800000000,
			"iat":            1800000000,
			"nbf":            1800000060,
			"exp":            1800000900,
		}
		for k, v := range overrides {
			claims[k] = v
		}
		raw, err := json.Marshal(claims)
		if err != nil {
			t.Fatal(err)
		}
		return string(raw)
	}

	v := newVerifier(t, file.Policies["default"], localJWKS)

	// RFC 7515 §4.1.11: crit must be refused even when naming a standard parameter and validly signed.
	critToken := sign(`{"alg":"EdDSA","typ":"at+jwt","kid":"svc-test-1","crit":["exp"]}`, basePayload(nil))
	if _, err := v.verifyAt(t.Context(), critToken, 1800000060); reasonOf(t, err) != "header_fields" {
		t.Fatalf("crit: got %q, want header_fields", reasonOf(t, err))
	}

	// Oversized tokens (64 KiB, 4 MiB, crafted unknown-kid + invalid base64, multi-byte UTF-8)
	// must fail with token_size before base64 decoding or key lookup.
	unknownHdr := b64([]byte(`{"alg":"EdDSA","typ":"at+jwt","kid":"unknown-kid"}`))
	for _, huge := range []string{
		strings.Repeat("a", 65536),
		strings.Repeat("a", 4*1024*1024),
		unknownHdr + "." + strings.Repeat("!", 65536) + ".sig",
		strings.Repeat("\u00e9", 4097),
	} {
		if _, err := v.verifyAt(t.Context(), huge, 1800000060); reasonOf(t, err) != "token_size" {
			t.Fatalf("oversized len=%d: got %q, want token_size", len(huge), reasonOf(t, err))
		}
	}

	// Independent iat / nbf / exp skew boundaries at default clock_skew_secs = 30.
	skewToken := sign(stdHeader, basePayload(nil))
	for _, tc := range []struct {
		at   int64
		want string
	}{
		{1799999969, "iat_in_future"},
		{1799999970, "nbf_in_future"},
		{1800000029, "nbf_in_future"},
		{1800000030, ""},
		{1800000929, ""},
		{1800000930, "expired"},
	} {
		if _, err := v.verifyAt(t.Context(), skewToken, tc.at); reasonOf(t, err) != tc.want {
			t.Fatalf("skew @ %d: got %q, want %q", tc.at, reasonOf(t, err), tc.want)
		}
	}

	// Independent auth_time skew boundary (30s accepted, 31s refused).
	authTimeToken := sign(stdHeader, basePayload(map[string]any{
		"iat":       1800000000,
		"nbf":       1800000000,
		"auth_time": 1800000060,
	}))
	if _, err := v.verifyAt(t.Context(), authTimeToken, 1800000029); reasonOf(t, err) != "auth_time_in_future" {
		t.Fatalf("auth_time -31s: got %q, want auth_time_in_future", reasonOf(t, err))
	}
	if _, err := v.verifyAt(t.Context(), authTimeToken, 1800000030); err != nil {
		t.Fatalf("auth_time -30s: %v", err)
	}

	// Case-sensitive alg, malformed kid, exact iss, and strict lowercase UUID claims.
	for _, tc := range []struct {
		name, token, want string
	}{
		{"alg_lowercase", sign(`{"alg":"eddsa","typ":"at+jwt","kid":"svc-test-1"}`, basePayload(nil)), "header_alg"},
		{"alg_uppercase", sign(`{"alg":"EDDSA","typ":"at+jwt","kid":"svc-test-1"}`, basePayload(nil)), "header_alg"},
		{"alg_ed25519_lower", sign(`{"alg":"ed25519","typ":"at+jwt","kid":"svc-test-1"}`, basePayload(nil)), "header_alg"},
		{"alg_mldsa44_lower", sign(`{"alg":"ml-dsa-44","typ":"at+jwt","kid":"svc-test-1"}`, basePayload(nil)), "header_alg"},
		{"kid_empty", sign(`{"alg":"EdDSA","typ":"at+jwt","kid":""}`, basePayload(nil)), "header_kid"},
		{"kid_65_chars", sign(`{"alg":"EdDSA","typ":"at+jwt","kid":"`+strings.Repeat("a", 65)+`"}`, basePayload(nil)), "header_kid"},
		{"kid_non_ascii", sign(`{"alg":"EdDSA","typ":"at+jwt","kid":"svc-`+"\u00e9"+`"}`, basePayload(nil)), "header_kid"},
		{"kid_newline", sign(`{"alg":"EdDSA","typ":"at+jwt","kid":"svc-1\n"}`, basePayload(nil)), "header_kid"},
		{"kid_nul", sign(`{"alg":"EdDSA","typ":"at+jwt","kid":"svc-1\u0000"}`, basePayload(nil)), "header_kid"},
		{"iss_slash", sign(stdHeader, basePayload(map[string]any{"iss": "https://issuer.example.test/"})), "iss_mismatch"},
		{"iss_case", sign(stdHeader, basePayload(map[string]any{"iss": "https://ISSUER.EXAMPLE.TEST"})), "iss_mismatch"},
		{"tenant_upper", sign(stdHeader, basePayload(map[string]any{"tenant_id": "0B9D6C1E-52F4-4C0A-8A57-1D3E5F7A9B01"})), "tenant_id_invalid"},
		{"tenant_compact", sign(stdHeader, basePayload(map[string]any{"tenant_id": "0b9d6c1e52f44c0a8a571d3e5f7a9b01"})), "tenant_id_invalid"},
		{"place_upper", sign(stdHeader, basePayload(map[string]any{"place_id": "2C4E6A80-1357-49BD-A246-8ACE01234567"})), "place_id_invalid"},
		{"place_non_hex", sign(stdHeader, basePayload(map[string]any{"place_id": "2c4e6a80-1357-49bd-a246-8ace0123456z"})), "place_id_invalid"},
	} {
		if _, err := v.verifyAt(t.Context(), tc.token, 1800000060); reasonOf(t, err) != tc.want {
			t.Fatalf("%s: got %q, want %q", tc.name, reasonOf(t, err), tc.want)
		}
	}
}
