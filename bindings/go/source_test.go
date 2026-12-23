package authtoken

import (
	"context"
	"crypto/tls"
	"encoding/pem"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"
)

func TestMain(m *testing.M) {
	slog.SetDefault(slog.New(slog.DiscardHandler))
	m.Run()
}

// The keys of the test tokens under chosen names, as a server would publish them.
func published(generation string, kids ...string) string {
	const x = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
	keys := make([]string, len(kids))
	for i, kid := range kids {
		keys[i] = `{"kty":"OKP","crv":"Ed25519","kid":"` + kid + `","x":"` + x + `"}`
	}
	return `{` + generation + `"keys":[` + strings.Join(keys, ",") + `]}`
}

// server answers slowly, counts the loads and can be down.
type server struct {
	mu    sync.Mutex
	loads int
	text  string
	err   error
}

func (s *server) fetch(context.Context) ([]byte, error) {
	time.Sleep(time.Second)
	s.mu.Lock()
	defer s.mu.Unlock()
	s.loads++
	return []byte(s.text), s.err
}

func (s *server) answer(text string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.text, s.err = text, err
}

func (s *server) wantLoads(t *testing.T, want int) {
	t.Helper()
	synctest.Wait()
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.loads != want {
		t.Fatalf("got %d loads, want %d", s.loads, want)
	}
}

func newSource(s *server) *keySource {
	return &keySource{
		refreshInterval: 300 * time.Second,
		hardTTL:         3600 * time.Second,
		cooldown:        30 * time.Second,
		fetch:           s.fetch,
	}
}

func has(t *testing.T, source *keySource, kid string) bool {
	t.Helper()
	start := time.Now()
	keys, err := source.current(t.Context())
	if err != nil {
		t.Fatal(err)
	}
	if waited := time.Since(start); waited != 0 {
		t.Fatalf("waited %v for the network", waited)
	}
	_, ok := keys[kid]
	return ok
}

func TestFirstCallersShareOneLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		source := newSource(s)
		var callers sync.WaitGroup
		for range 100 {
			callers.Go(func() {
				keys, err := source.current(t.Context())
				if _, ok := keys["a"]; err != nil || !ok {
					t.Errorf("keys %v, error %v", keys, err)
				}
			})
		}
		callers.Wait()
		s.wantLoads(t, 1)
	})
}

func TestSlowServerGetsOneRequestAtATime(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		source := newSource(s)
		source.cooldown = 100 * time.Millisecond
		source.refresh()
		time.Sleep(500 * time.Millisecond)
		source.refresh()
		time.Sleep(time.Second)
		s.wantLoads(t, 1)
	})
}

func TestNewKeyArrivesInTheBackground(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		source := newSource(s)
		_, _ = source.current(t.Context())

		s.answer(published("", "a", "b"), nil)
		time.Sleep(298 * time.Second)
		has(t, source, "a")
		s.wantLoads(t, 1)
		time.Sleep(time.Second)
		has(t, source, "a")
		time.Sleep(2 * time.Second)
		if !has(t, source, "b") {
			t.Fatal("the new key is not there")
		}
		s.wantLoads(t, 2)

		s.answer(published("", "b"), nil)
		time.Sleep(300 * time.Second)
		has(t, source, "b")
		time.Sleep(2 * time.Second)
		if has(t, source, "a") {
			t.Fatal("the withdrawn key still works")
		}
	})
}

func TestUnknownKeysDoNotFloodTheServer(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		source := newSource(s)
		_, _ = source.current(t.Context())
		// 1000 tokens with invented keys in 100 seconds, while the server first works, then fails.
		// A load takes one second.
		for i := range 1000 {
			if i == 500 {
				s.answer("", errors.New("down"))
			}
			has(t, source, "a")
			source.refresh()
			time.Sleep(100 * time.Millisecond)
		}
		s.wantLoads(t, 1+3)
	})
}

func TestPauseAfterFailuresGrows(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{err: errors.New("down")}
		source := newSource(s)
		_, _ = source.current(t.Context())
		for i, pause := range []int{1, 2, 4, 8, 16, 30, 30} {
			// Any number of callers during the pause gets the answer at once and loads nothing.
			for range pause*10 - 1 {
				start := time.Now()
				if _, err := source.current(t.Context()); !errors.Is(err, ErrKeysUnavailable) {
					t.Fatalf("got %v", err)
				}
				if time.Since(start) != 0 {
					t.Fatal("waited during the pause")
				}
				time.Sleep(100 * time.Millisecond)
			}
			s.wantLoads(t, i+1)
			time.Sleep(100*time.Millisecond + time.Duration(pause)*time.Second/5)
			_, _ = source.current(t.Context())
			s.wantLoads(t, i+2)
		}

		// A good load ends the row: the next failure starts again with one second.
		s.answer(published("", "a"), nil)
		time.Sleep(36 * time.Second)
		if _, err := source.current(t.Context()); err != nil {
			t.Fatal(err)
		}
		s.answer("", errors.New("down"))
		time.Sleep(300 * time.Second)
		has(t, source, "a")
		time.Sleep(2200 * time.Millisecond)
		has(t, source, "a")
		time.Sleep(1100 * time.Millisecond)
		s.wantLoads(t, 9+2)
	})
}

func TestPauseIsRandomAndNeverShorter(t *testing.T) {
	for failures, least := range map[int]time.Duration{1: 1, 2: 2, 3: 4, 4: 8, 5: 16, 6: 30, 7: 30, 1000: 30} {
		seen := map[time.Duration]bool{}
		for range 100 {
			pause := pauseAfter(failures)
			if pause < least*time.Second || pause > least*time.Second*6/5 {
				t.Fatalf("after %d failures: %v", failures, pause)
			}
			seen[pause] = true
		}
		if len(seen) < 50 {
			t.Fatalf("after %d failures: only %d different pauses", failures, len(seen))
		}
	}
}

func TestTokenWithUnknownKeyStartsALoad(t *testing.T) {
	token := readVectors[tokenFile](t, "tokens.json").Tokens[0].Token
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		verifier := &Verifier{keys: newSource(s)}
		for _, loads := range []int{1, 2} {
			_, err := verifier.Verify(t.Context(), token)
			if reason := reasonOf(t, err); reason != "key_unknown" {
				t.Fatalf("got %q", reason)
			}
			time.Sleep(30 * time.Second)
			s.wantLoads(t, loads)
		}
	})
}

func TestServerIsDown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		source := newSource(s)
		_, _ = source.current(t.Context())
		s.answer("", errors.New("down"))

		// The old keys work for an hour.
		time.Sleep(300 * time.Second)
		for range 3298 {
			if !has(t, source, "a") {
				t.Fatal("the key is gone")
			}
			time.Sleep(time.Second)
		}
		time.Sleep(time.Second)
		if _, err := source.current(t.Context()); !errors.Is(err, ErrKeysUnavailable) {
			t.Fatalf("old keys still work: %v", err)
		}

		s.answer(published("", "a"), nil)
		time.Sleep(37 * time.Second)
		keys, err := source.current(t.Context())
		if _, ok := keys["a"]; err != nil || !ok {
			t.Fatalf("not back: %v", err)
		}
	})
}

func TestNoKeysYet(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{err: errors.New("down")}
		source := newSource(s)
		verifier := &Verifier{keys: source}
		for range 20 {
			// Without keys nothing is said about the token, not even that it is no token.
			if _, err := verifier.Verify(t.Context(), "junk"); !errors.Is(err, ErrKeysUnavailable) {
				t.Fatalf("got %v", err)
			}
		}
		s.wantLoads(t, 1)
	})
}

func TestCallerThatGivesUpDoesNotStopTheLoad(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "a")}
		source := newSource(s)
		ctx, cancel := context.WithTimeout(t.Context(), time.Millisecond)
		defer cancel()
		_, err := source.current(ctx)
		if !errors.Is(err, ErrKeysUnavailable) || !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v", err)
		}
		time.Sleep(time.Second)
		if !has(t, source, "a") {
			t.Fatal("the load was lost")
		}
	})
}

func TestBadOrOlderSetDoesNotReplaceTheKeys(t *testing.T) {
	for name, next := range map[string]string{
		"error page":            "<html>",
		"no keys":               `{"keys":[]}`,
		"lower generation":      published(`"generation":6,`, "b"),
		"generation is gone":    published("", "b"),
		"same number, new keys": published(`"generation":7,`, "b"),
	} {
		t.Run(name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				s := &server{text: published(`"generation":7,`, "a")}
				source := newSource(s)
				_, _ = source.current(t.Context())
				s.answer(next, nil)
				time.Sleep(300 * time.Second)
				has(t, source, "a")
				time.Sleep(2 * time.Second)
				if !has(t, source, "a") || has(t, source, "b") {
					t.Fatal("the keys were replaced")
				}
				s.answer(published(`"generation":8,`, "b"), nil)
				time.Sleep(30 * time.Second)
				has(t, source, "b")
				time.Sleep(2 * time.Second)
				if !has(t, source, "b") {
					t.Fatal("the next edition was not taken")
				}
			})
		})
	}
}

func TestFetch(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/keys", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("{}")) })
	mux.Handle("/moved", http.RedirectHandler("/keys", http.StatusFound))
	mux.HandleFunc("/broken", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusBadGateway) })
	mux.HandleFunc("/endless", func(w http.ResponseWriter, _ *http.Request) {
		for {
			if _, err := w.Write(make([]byte, 65536)); err != nil {
				return
			}
		}
	})
	mux.HandleFunc("/silent", func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() })
	web := httptest.NewServer(mux)
	defer web.Close()
	fetch := func(path string) ([]byte, error) {
		return fetchFrom(web.URL+path, 200*time.Millisecond, nil)(t.Context())
	}

	if text, err := fetch("/keys"); err != nil || string(text) != "{}" {
		t.Fatalf("got %q, %v", text, err)
	}
	for _, path := range []string{"/moved", "/broken", "/silent"} {
		if _, err := fetch(path); err == nil {
			t.Errorf("%s: no error", path)
		}
	}
	if text, err := fetch("/endless"); err != nil || len(text) != maxKeySetBytes+1 {
		t.Errorf("got %d bytes, %v", len(text), err)
	}
}

func serverCertPEM(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	return string(pem.EncodeToMemory(&pem.Block{
		Type:  "CERTIFICATE",
		Bytes: srv.Certificate().Raw,
	}))
}

// Contract v3 rule 5: HTTPS JWKS loader uses strict TLS 1.3 and supports custom CA certificates.
func TestFetchTLS13WithCustomCA(t *testing.T) {
	jwks := readFile(t, "jwks.json")
	var negotiatedVersion atomic.Uint32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS != nil {
			negotiatedVersion.Store(uint32(r.TLS.Version))
		}
		_, _ = w.Write(jwks)
	}))
	srv.TLS = &tls.Config{MinVersion: tls.VersionTLS13}
	srv.StartTLS()
	defer srv.Close()

	caPEM := serverCertPEM(t, srv)
	file := readVectors[tokenFile](t, "tokens.json")
	tokenOf := func(name string) string {
		for _, c := range file.Tokens {
			if c.Name == name {
				return c.Token
			}
		}
		t.Fatalf("missing vector %q", name)
		return ""
	}

	// Without custom CA, the self-signed server certificate is refused.
	cfgNoCA, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	cfgNoCA.JWKSURI = &srv.URL
	vNoCA, err := New(cfgNoCA)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := vNoCA.verifyAt(t.Context(), tokenOf("person"), file.Now); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("expected ErrKeysUnavailable without custom CA, got %v", err)
	}

	// With TLSCAPEM, TLS 1.3 succeeds and verifies Ed25519, ML-DSA-44 and ML-DSA-65 tokens.
	cfg, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	cfg.JWKSURI = &srv.URL
	cfg.TLSCAPEM = &caPEM
	verifier, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"person", "person_mldsa44", "person_mldsa65", "person_mldsa65_with_cnf_jkt"} {
		if _, err := verifier.verifyAt(t.Context(), tokenOf(name), file.Now); err != nil {
			t.Fatalf("%s over TLS 1.3 failed: %v", name, err)
		}
	}
	if got := uint16(negotiatedVersion.Load()); got != tls.VersionTLS13 {
		t.Fatalf("negotiated TLS version = %#x, want TLS 1.3 (%#x)", got, tls.VersionTLS13)
	}
}

// Contract v3 rule 5: TLS 1.2-only JWKS servers must be refused even with a trusted CA.
func TestFetchRejectsTLS12OnlyServer(t *testing.T) {
	jwks := readFile(t, "jwks.json")
	var hits atomic.Int32
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(jwks)
	}))
	srv.TLS = &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: tls.VersionTLS12,
	}
	srv.StartTLS()
	defer srv.Close()

	caPEM := serverCertPEM(t, srv)
	pool, ok := parseCAPEM(caPEM)
	if !ok {
		t.Fatal("failed to parse test server CA PEM")
	}

	if _, err := fetchFrom(srv.URL, time.Second, pool)(t.Context()); err == nil {
		t.Fatal("fetchFrom unexpectedly accepted a TLS 1.2-only server")
	}
	if hits.Load() != 0 {
		t.Fatalf("TLS 1.2-only server handler was reached %d times, want 0", hits.Load())
	}

	file := readVectors[tokenFile](t, "tokens.json")
	cfg, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	cfg.JWKSURI = &srv.URL
	cfg.TLSCAPEM = &caPEM
	verifier, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := verifier.verifyAt(t.Context(), file.Tokens[0].Token, file.Now); !errors.Is(err, ErrKeysUnavailable) {
		t.Fatalf("expected ErrKeysUnavailable against TLS 1.2-only server, got %v", err)
	}
	if hits.Load() != 0 {
		t.Fatalf("TLS 1.2-only server handler was reached %d times, want 0", hits.Load())
	}
}

// The whole way, over HTTP and from many goroutines, for the race detector.
func TestVerifyWithKeysFromTheNetwork(t *testing.T) {
	jwks := readFile(t, "jwks.json")
	web := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write(jwks) }))
	defer web.Close()
	file := readVectors[tokenFile](t, "tokens.json")
	config, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	config.JWKSURI = &web.URL
	verifier, err := New(config)
	if err != nil {
		t.Fatal(err)
	}
	var callers sync.WaitGroup
	for range 8 {
		callers.Go(func() {
			for _, test := range file.Tokens {
				if test.Policy != "default" {
					continue
				}
				_, err := verifier.verifyAt(t.Context(), test.Token, file.Now)
				if (err == nil) != test.Accept {
					t.Errorf("%s: %v", test.Name, err)
				}
			}
		})
	}
	callers.Wait()
}

func TestKeyRotationOverlapVerifiesRealTokens(t *testing.T) {
	const (
		x1 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
		x2 = "7UkoxijRwsbq6QM4kFmVYSlZJzpcY_k2NsFGFKyHN9E"
	)
	jwksOf := func(gen string, pairs ...[2]string) string {
		keys := make([]string, len(pairs))
		for i, kv := range pairs {
			keys[i] = `{"kty":"OKP","crv":"Ed25519","kid":"` + kv[0] + `","x":"` + kv[1] + `"}`
		}
		return `{"generation":` + gen + `,"keys":[` + strings.Join(keys, ",") + `]}`
	}
	file := readVectors[tokenFile](t, "tokens.json")
	tokenOf := func(name string) string {
		for _, c := range file.Tokens {
			if c.Name == name {
				return c.Token
			}
		}
		t.Fatalf("missing vector %q", name)
		return ""
	}
	v1Token := tokenOf("person")
	v2Token := tokenOf("second_key")

	synctest.Test(t, func(t *testing.T) {
		s := &server{text: jwksOf("1", [2]string{"access-1", x1})}
		cfg, err := ParseConfig(file.Policies["default"])
		if err != nil {
			t.Fatal(err)
		}
		verifier := &Verifier{
			policy: policy{
				issuer:       cfg.Issuer,
				audience:     cfg.Audience,
				allowedKinds: cfg.AllowedPrincipalKinds,
				clockSkew:    *cfg.ClockSkewSecs,
				maxLifetime:  *cfg.MaxTokenLifetimeSecs,
			},
			keys: newSource(s),
		}

		// Phase 1: only access-1 is published.
		claims, err := verifier.verifyAt(t.Context(), v1Token, file.Now)
		if err != nil || claims.KeyID != "access-1" {
			t.Fatalf("phase 1 v1: claims=%v err=%v", claims, err)
		}
		if _, err := verifier.verifyAt(t.Context(), v2Token, file.Now); reasonOf(t, err) != "key_unknown" {
			t.Fatalf("phase 1 v2: got %v, want key_unknown", err)
		}

		// Phase 2: overlap publishes both access-1 and access-2.
		s.answer(jwksOf("2", [2]string{"access-1", x1}, [2]string{"access-2", x2}), nil)
		time.Sleep(31 * time.Second)
		_, _ = verifier.verifyAt(t.Context(), v2Token, file.Now)
		time.Sleep(2 * time.Second)
		if claims, err := verifier.verifyAt(t.Context(), v1Token, file.Now); err != nil || claims.KeyID != "access-1" {
			t.Fatalf("phase 2 v1: claims=%v err=%v", claims, err)
		}
		if claims, err := verifier.verifyAt(t.Context(), v2Token, file.Now); err != nil || claims.KeyID != "access-2" {
			t.Fatalf("phase 2 v2: claims=%v err=%v", claims, err)
		}

		// Phase 3: cutover retires access-1, keeping only access-2.
		s.answer(jwksOf("3", [2]string{"access-2", x2}), nil)
		time.Sleep(300 * time.Second)
		if _, err := verifier.verifyAt(t.Context(), v2Token, file.Now); err != nil {
			t.Fatalf("phase 3 trigger refresh: %v", err)
		}
		time.Sleep(2 * time.Second)
		if claims, err := verifier.verifyAt(t.Context(), v2Token, file.Now); err != nil || claims.KeyID != "access-2" {
			t.Fatalf("phase 3 v2: claims=%v err=%v", claims, err)
		}
		if _, err := verifier.verifyAt(t.Context(), v1Token, file.Now); reasonOf(t, err) != "key_unknown" {
			t.Fatalf("phase 3 v1: got %v, want key_unknown", err)
		}
	})
}

func TestFetchResilience(t *testing.T) {
	var targetHits, giantWritten int
	var mu sync.Mutex
	mux := http.NewServeMux()
	mux.HandleFunc("/secret-target", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		targetHits++
		mu.Unlock()
		_, _ = w.Write([]byte("{}"))
	})
	for path, code := range map[string]int{
		"/r301": http.StatusMovedPermanently,
		"/r302": http.StatusFound,
		"/r303": http.StatusSeeOther,
		"/r307": http.StatusTemporaryRedirect,
		"/r308": http.StatusPermanentRedirect,
	} {
		mux.Handle(path, http.RedirectHandler("/secret-target", code))
	}
	mux.HandleFunc("/e500", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) })
	mux.HandleFunc("/e503", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusServiceUnavailable) })
	mux.HandleFunc("/giant-cl", func(w http.ResponseWriter, _ *http.Request) {
		body := make([]byte, 2*1024*1024)
		w.Header().Set("Content-Length", "2097152")
		w.WriteHeader(http.StatusOK)
		n, _ := w.Write(body)
		mu.Lock()
		giantWritten += n
		mu.Unlock()
	})
	mux.HandleFunc("/drops", func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		for range 40 {
			if _, err := w.Write([]byte(" ")); err != nil {
				return
			}
			if flusher != nil {
				flusher.Flush()
			}
			select {
			case <-r.Context().Done():
				return
			case <-time.After(50 * time.Millisecond):
			}
		}
	})
	mux.HandleFunc("/stall-after-byte", func(w http.ResponseWriter, r *http.Request) {
		flusher, _ := w.(http.Flusher)
		w.WriteHeader(http.StatusOK)
		select {
		case <-r.Context().Done():
			return
		case <-time.After(120 * time.Millisecond):
		}
		_, _ = w.Write([]byte("{"))
		if flusher != nil {
			flusher.Flush()
		}
		<-r.Context().Done()
	})
	web := httptest.NewServer(mux)
	defer web.Close()

	for _, path := range []string{"/r301", "/r302", "/r303", "/r307", "/r308", "/e500", "/e503", "/giant-cl", "/drops", "/stall-after-byte"} {
		start := time.Now()
		if _, err := fetchFrom(web.URL+path, 250*time.Millisecond, nil)(t.Context()); err == nil {
			t.Errorf("%s: expected error, got nil", path)
		}
		if elapsed := time.Since(start); elapsed > time.Second {
			t.Errorf("%s: took too long (%v)", path, elapsed)
		}
	}
	mu.Lock()
	defer mu.Unlock()
	if targetHits != 0 {
		t.Fatalf("redirect target was hit %d times, want 0", targetHits)
	}
}

func TestConcurrentUnknownKidThunderingHerdAndBackoff(t *testing.T) {
	file := readVectors[tokenFile](t, "tokens.json")
	var v2Token string
	for _, c := range file.Tokens {
		if c.Name == "second_key" {
			v2Token = c.Token
		}
	}
	synctest.Test(t, func(t *testing.T) {
		s := &server{text: published("", "access-1")}
		source := newSource(s)
		verifier := &Verifier{keys: source}
		if _, err := source.current(t.Context()); err != nil {
			t.Fatal(err)
		}
		time.Sleep(31 * time.Second)

		var callers sync.WaitGroup
		for range 100 {
			callers.Go(func() {
				if _, err := verifier.verifyAt(t.Context(), v2Token, file.Now); reasonOf(t, err) != "key_unknown" {
					t.Errorf("got %v, want key_unknown", err)
				}
			})
		}
		callers.Wait()
		time.Sleep(2 * time.Second)
		s.wantLoads(t, 2)

		// Failure backoff > cooldown must not be bypassed by unknown kid.
		source.mu.Lock()
		source.failures = 6
		source.pause = 36 * time.Second
		source.finishedAt = time.Now()
		source.mu.Unlock()
		time.Sleep(31 * time.Second)
		_, _ = verifier.verifyAt(t.Context(), v2Token, file.Now)
		time.Sleep(2 * time.Second)
		s.wantLoads(t, 2)
	})
}

func TestMalformedJWKsAndForeignAlgorithmsKeepValidKeys(t *testing.T) {
	const x1 = "iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1w"
	file := readVectors[tokenFile](t, "tokens.json")
	var v1Token string
	for _, c := range file.Tokens {
		if c.Name == "person" {
			v1Token = c.Token
		}
	}
	cfg, err := ParseConfig(file.Policies["default"])
	if err != nil {
		t.Fatal(err)
	}
	mixed := `{"generation":1,"keys":[` +
		`{"kty":"RSA","kid":"rsa-1","n":"AQAB","e":"AQAB"},` +
		`{"kty":"EC","crv":"P-256","kid":"access-1","x":"AA","y":"AA"},` +
		`{"kty":"OKP","crv":"Ed448","kid":"ed448-1","x":"` + x1 + `"},` +
		`{"kty":"AKP","alg":"ML-DSA-87","kid":"m87-1","pub":"AAAA"},` +
		`{"kty":"OKP","crv":"Ed25519","use":"enc","kid":"enc-1","x":"` + x1 + `"},` +
		`{"kty":"OKP","crv":"Ed25519","alg":"EdDSA","use":"sig","key_ops":["verify"],"kid":"access-1","x":"` + x1 + `"}` +
		`]}`
	brokenCases := []string{
		`{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"!!!not-base64url!!!"}]}`,
		`{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"AAAA"}]}`,
		`{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"iojj3XQJ8ZX9UtstPLpdcspnCb8dlBIb83SIAbQPb1wA"}]}`,
		`{"generation":2,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"` + x1 + `"},{"kty":"OKP","crv":"Ed25519","kid":"bad-2","x":"short"}]}`,
		`{"generation":2,"note":1e400,"keys":[{"kty":"OKP","crv":"Ed25519","kid":"access-1","x":"` + x1 + `"}]}`,
		`{"keys":[truncated`,
	}

	synctest.Test(t, func(t *testing.T) {
		s := &server{text: mixed}
		verifier := &Verifier{
			policy: policy{
				issuer:       cfg.Issuer,
				audience:     cfg.Audience,
				allowedKinds: cfg.AllowedPrincipalKinds,
				clockSkew:    *cfg.ClockSkewSecs,
				maxLifetime:  *cfg.MaxTokenLifetimeSecs,
			},
			keys: newSource(s),
		}
		if claims, err := verifier.verifyAt(t.Context(), v1Token, file.Now); err != nil || claims.KeyID != "access-1" {
			t.Fatalf("mixed JWKS: claims=%v err=%v", claims, err)
		}
		for _, broken := range brokenCases {
			s.answer(broken, nil)
			time.Sleep(300 * time.Second)
			if claims, err := verifier.verifyAt(t.Context(), v1Token, file.Now); err != nil || claims.KeyID != "access-1" {
				t.Fatalf("stale cache failed on %s: claims=%v err=%v", broken, claims, err)
			}
			time.Sleep(2 * time.Second)
			if claims, err := verifier.verifyAt(t.Context(), v1Token, file.Now); err != nil || claims.KeyID != "access-1" {
				t.Fatalf("broken JWKS overwrote cache on %s: claims=%v err=%v", broken, claims, err)
			}
		}
	})
}
