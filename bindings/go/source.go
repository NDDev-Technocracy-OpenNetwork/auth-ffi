package authtoken

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"sync"
	"time"
)

const fetchTimeout = 5 * time.Second

// maxPause is the longest pause after failed loads, without its random part.
const maxPause = 30 * time.Second

// keySource holds the current keys and loads new ones, one load at a time. An unknown key id starts
// a load at most once per cooldown, and after a failed load there is a growing pause.
type keySource struct {
	refreshInterval, hardTTL, cooldown time.Duration
	// fetch is nil when the keys are given in the settings.
	fetch func(context.Context) ([]byte, error)

	mu         sync.Mutex
	set        *keySet
	loadedAt   time.Time
	finishedAt time.Time
	failures   int
	pause      time.Duration
	loading    chan struct{}
}

// current returns the keys at once if there are usable ones, otherwise it waits for one load.
func (s *keySource) current(ctx context.Context) (map[string]publicKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.isFresh(s.refreshInterval) {
		s.startLoad(s.pause)
	}
	if loading := s.loading; loading != nil && !s.isFresh(s.hardTTL) {
		s.mu.Unlock()
		select {
		case <-loading:
		case <-ctx.Done():
		}
		s.mu.Lock()
	}
	if !s.isFresh(s.hardTTL) {
		return nil, errors.Join(ErrKeysUnavailable, ctx.Err())
	}
	return s.set.keys, nil
}

// refresh loads the keys in the background: a token named a key that is not among them.
func (s *keySource) refresh() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.startLoad(s.cooldown)
}

// pauseAfter is at least 1, 2, 4, 8, 16 and then 30 seconds. The random part of up to 20 percent keeps
// many verifiers from coming at the same moment.
func pauseAfter(failures int) time.Duration {
	pause := min(time.Second<<min(failures-1, 5), maxPause)
	return pause + rand.N(pause/5)
}

func (s *keySource) isFresh(age time.Duration) bool {
	return s.set != nil && (s.fetch == nil || time.Since(s.loadedAt) < age)
}

func (s *keySource) startLoad(pause time.Duration) {
	required := max(pause, s.pause)
	if s.fetch == nil || s.loading != nil || time.Since(s.finishedAt) < required {
		return
	}
	s.loading = make(chan struct{})
	go s.load(time.Now())
}

func (s *keySource) load(startedAt time.Time) {
	// One caller that gives up must not stop the load that others wait for.
	text, err := s.fetch(context.Background())
	reason := "jwks_unreachable"
	var next *keySet
	if err == nil {
		next, reason = parseKeySet(text)
	}

	s.mu.Lock()
	defer s.mu.Unlock()
	if next != nil && s.set != nil && !s.set.mayBeReplacedBy(next) {
		next, reason = nil, "jwks_generation"
	}
	s.finishedAt = time.Now()
	if next != nil {
		s.set, s.loadedAt, s.failures, s.pause = next, startedAt, 0, 0
	} else {
		s.failures++
		s.pause = pauseAfter(s.failures)
		slog.Warn("access token keys were not updated", "reason", reason, "error", err)
	}
	close(s.loading)
	s.loading = nil
}

// isAllowedAddress accepts https, and plain http only on loopback.
func isAllowedAddress(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	host := parsed.Hostname()
	local := host == "localhost" || net.ParseIP(host).IsLoopback()
	return parsed.Scheme == "https" || parsed.Scheme == "http" && local
}

func fetchFrom(address string, timeout time.Duration, rootCAs *x509.CertPool) func(context.Context) ([]byte, error) {
	dialTimeout := min(timeout, 3*time.Second)
	transport := &http.Transport{
		Proxy: http.ProxyFromEnvironment,
		DialContext: (&net.Dialer{
			Timeout:   dialTimeout,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			RootCAs:    rootCAs,
		},
		TLSHandshakeTimeout:   dialTimeout,
		ResponseHeaderTimeout: timeout,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          4,
		IdleConnTimeout:       90 * time.Second,
	}
	client := &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
	return func(ctx context.Context) ([]byte, error) {
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, address, nil)
		if err != nil {
			return nil, err
		}
		response, err := client.Do(request)
		if err != nil {
			return nil, err
		}
		defer response.Body.Close()
		if response.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("HTTP status %d", response.StatusCode)
		}
		if response.ContentLength > maxKeySetBytes {
			return nil, fmt.Errorf("the answer is longer than a key set (%d bytes)", response.ContentLength)
		}
		// One byte over the limit is enough for rule S1 to refuse the set.
		return io.ReadAll(io.LimitReader(response.Body, maxKeySetBytes+1))
	}
}
