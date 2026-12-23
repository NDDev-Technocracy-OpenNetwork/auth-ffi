package main

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	authtoken "github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/bindings/go"
)

const (
	defaultPort   = "8080"
	meHTTPTimeout = 5 * time.Second
)

type serviceConfig struct {
	port                    string
	issuer                  string
	audience                string
	jwksURL                 string
	caCert                  string
	meURL                   string
	jwksRefreshIntervalSecs *int64
}

func configFromEnv(getenv func(string) string) (serviceConfig, error) {
	cfg := serviceConfig{
		port:     strings.TrimSpace(getenv("PORT")),
		issuer:   strings.TrimSpace(getenv("AUTH_ISSUER")),
		audience: strings.TrimSpace(getenv("AUTH_AUDIENCE")),
		jwksURL:  strings.TrimSpace(getenv("AUTH_JWKS_URL")),
		caCert:   strings.TrimSpace(getenv("AUTH_CA_CERT")),
		meURL:    strings.TrimSpace(getenv("AUTH_ME_URL")),
	}
	if cfg.port == "" {
		cfg.port = defaultPort
	}
	var missing []string
	if cfg.issuer == "" {
		missing = append(missing, "AUTH_ISSUER")
	}
	if cfg.audience == "" {
		missing = append(missing, "AUTH_AUDIENCE")
	}
	if cfg.jwksURL == "" {
		missing = append(missing, "AUTH_JWKS_URL")
	}
	if len(missing) > 0 {
		return serviceConfig{}, fmt.Errorf("missing required environment variable(s): %s", strings.Join(missing, ", "))
	}
	return cfg, nil
}

type service struct {
	verifier *authtoken.Verifier
	meURL    string
	meClient *http.Client
	mux      *http.ServeMux
}

func newService(cfg serviceConfig) (*service, error) {
	var caPEM *string
	var rootCAs *x509.CertPool
	if cfg.caCert != "" {
		pemText, err := loadCAPEM(cfg.caCert)
		if err != nil {
			return nil, err
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(pemText)) {
			return nil, errors.New("AUTH_CA_CERT does not contain valid PEM certificates")
		}
		caPEM = &pemText
		rootCAs = pool
	}

	verifier, err := authtoken.New(authtoken.Config{
		Issuer:                  cfg.issuer,
		Audience:                cfg.audience,
		AllowedPrincipalKinds:   []string{"interactive", "service"},
		JWKSURI:                 &cfg.jwksURL,
		TLSCAPEM:                caPEM,
		JWKSRefreshIntervalSecs: cfg.jwksRefreshIntervalSecs,
	})
	if err != nil {
		return nil, err
	}

	var meClient *http.Client
	if cfg.meURL != "" {
		if !isAllowedURL(cfg.meURL) {
			return nil, errors.New("AUTH_ME_URL must be an https URL (or http on loopback)")
		}
		meClient = newTLS13Client(rootCAs, meHTTPTimeout)
	}

	svc := &service{
		verifier: verifier,
		meURL:    cfg.meURL,
		meClient: meClient,
		mux:      http.NewServeMux(),
	}
	svc.mux.HandleFunc("GET /healthz", svc.handleHealthz)
	svc.mux.HandleFunc("GET /protected", svc.handleProtected)
	return svc, nil
}

func (s *service) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *service) handleHealthz(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok"))
}

type protectedResponse struct {
	Sub           string  `json:"sub"`
	TenantID      string  `json:"tenant_id"`
	PlaceID       *string `json:"place_id"`
	PrincipalKind string  `json:"principal_kind"`
}

type errorResponse struct {
	Error string `json:"error"`
}

func (s *service) handleProtected(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	token, ok := bearerToken(r)
	if !ok {
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid_token"})
		return
	}

	claims, err := s.verifier.Verify(r.Context(), token)
	if err != nil {
		if errors.Is(err, authtoken.ErrKeysUnavailable) {
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "keys_unavailable"})
			return
		}
		if refused, ok := errors.AsType[*authtoken.Refused](err); ok {
			slog.Info("access token refused", "reason", refused.Reason)
		}
		writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid_token"})
		return
	}

	if s.meURL != "" {
		active, err := s.checkSession(r.Context(), token)
		if err != nil {
			slog.Warn("AUTH_ME_URL check failed", "error", err)
			writeJSON(w, http.StatusServiceUnavailable, errorResponse{Error: "auth_unavailable"})
			return
		}
		if !active {
			writeJSON(w, http.StatusUnauthorized, errorResponse{Error: "invalid_token"})
			return
		}
	}

	writeJSON(w, http.StatusOK, protectedResponse{
		Sub:           claims.Subject,
		TenantID:      claims.TenantID,
		PlaceID:       claims.PlaceID,
		PrincipalKind: claims.PrincipalKind,
	})
}

func (s *service) checkSession(ctx context.Context, token string) (bool, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.meURL, nil)
	if err != nil {
		return false, err
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")

	resp, err := s.meClient.Do(req)
	if err != nil {
		return false, err
	}
	defer func() {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
	}()

	switch {
	case resp.StatusCode >= 200 && resp.StatusCode < 300:
		return true, nil
	case resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden:
		slog.Info("access token rejected by AUTH_ME_URL", "status", resp.StatusCode)
		return false, nil
	default:
		return false, fmt.Errorf("unexpected AUTH_ME_URL status %d", resp.StatusCode)
	}
}

func bearerToken(r *http.Request) (string, bool) {
	values := r.Header.Values("Authorization")
	if len(values) != 1 {
		return "", false
	}
	token, ok := strings.CutPrefix(values[0], "Bearer ")
	if !ok || token == "" || strings.ContainsAny(token, " \t\r\n") {
		return "", false
	}
	return token, true
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	body, err := json.Marshal(payload)
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func loadCAPEM(value string) (string, error) {
	if strings.Contains(value, "-----BEGIN CERTIFICATE-----") {
		return value, nil
	}
	data, err := os.ReadFile(value)
	if err != nil {
		return "", fmt.Errorf("read AUTH_CA_CERT: %w", err)
	}
	return string(data), nil
}

func isAllowedURL(address string) bool {
	parsed, err := url.Parse(address)
	if err != nil || parsed.Hostname() == "" || parsed.User != nil || parsed.Fragment != "" {
		return false
	}
	host := parsed.Hostname()
	local := host == "localhost" || net.ParseIP(host).IsLoopback()
	return parsed.Scheme == "https" || parsed.Scheme == "http" && local
}

func newTLS13Client(rootCAs *x509.CertPool, timeout time.Duration) *http.Client {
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
	return &http.Client{
		Timeout:       timeout,
		Transport:     transport,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func main() {
	cfg, err := configFromEnv(os.Getenv)
	if err != nil {
		slog.Error("invalid configuration", "error", err)
		os.Exit(1)
	}
	svc, err := newService(cfg)
	if err != nil {
		slog.Error("failed to initialize verifier", "error", err)
		os.Exit(1)
	}

	srv := &http.Server{
		Addr:              ":" + cfg.port,
		Handler:           svc,
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		shutdownCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shutdownCtx)
	}()

	slog.Info("listening", "addr", srv.Addr)
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("server stopped with error", "error", err)
		os.Exit(1)
	}
}
