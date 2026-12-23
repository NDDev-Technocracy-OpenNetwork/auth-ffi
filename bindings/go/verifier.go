// Package authtoken checks access tokens with the Go standard library only.
//
// It follows the access token contract, version 3:
// https://github.com/NDDev-Technocracy-OpenNetwork/oxi-auth-verify/blob/main/docs/access-token.md
//
// An accepted token says who is calling. It does not say what the caller may do or whether the
// session was revoked a minute ago: ask the auth service about that.
package authtoken

import (
	"context"
	"crypto/x509"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"
)

const maxTLSCAPEMBytes = 64 * 1024

// Config holds the settings of a [Verifier]. A nil pointer means that the setting is not given.
type Config struct {
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	// AllowedPrincipalKinds lists who may come in: interactive, service.
	AllowedPrincipalKinds []string `json:"allowed_principal_kinds"`
	RequiredTenantID      *string  `json:"required_tenant_id"`
	RequiredPlaceID       *string  `json:"required_place_id"`
	// ClockSkewSecs is from 0 to 300, 30 by default.
	ClockSkewSecs *int64 `json:"clock_skew_secs"`
	// MaxTokenLifetimeSecs is from 1 to 3600, 3600 by default.
	MaxTokenLifetimeSecs *int64 `json:"max_token_lifetime_secs"`

	// Give either JWKS, the text of a key set, or JWKSURI, its address. The address must use https
	// (strict TLS 1.3), except on loopback for local tests. Use the keys for access tokens, never
	// the keys for ID tokens.
	JWKS    *string `json:"jwks"`
	JWKSURI *string `json:"jwks_uri"`
	// TLSCAPEM holds optional PEM-encoded root CA certificates for verifying JWKSURI.
	// When nil, the system root certificates are used.
	TLSCAPEM *string `json:"tls_ca_pem"`
	// JWKSRefreshIntervalSecs is the age at which the keys are loaded again, 300 by default.
	JWKSRefreshIntervalSecs *int64 `json:"jwks_refresh_interval_secs"`
	// JWKSHardTTLSecs is how long the keys work while loading fails, 3600 by default.
	JWKSHardTTLSecs *int64 `json:"jwks_hard_ttl_secs"`
	// UnknownKidRefreshCooldownSecs is how often an unknown key id may start a load. It is from 30
	// to 3600, 30 by default.
	UnknownKidRefreshCooldownSecs *int64 `json:"unknown_kid_refresh_cooldown_secs"`
}

// ParseConfig reads a [Config] from JSON. It refuses an unknown setting and null, so that a typing
// error cannot switch a check off.
func ParseConfig(text []byte) (Config, error) {
	var config Config
	settings, ok := parseObject(text, false)
	if !ok {
		return config, errors.New("authtoken: the settings are not a JSON object")
	}
	for name, setting := range settings {
		if setting.Kind() == 'n' {
			return config, fmt.Errorf("authtoken: %s must not be null", name)
		}
	}
	if err := json.Unmarshal(text, &config, json.RejectUnknownMembers(true)); err != nil {
		return config, fmt.Errorf("authtoken: settings: %w", err)
	}
	return config, nil
}

// ErrKeysUnavailable means that there are no usable keys, so nothing is known about the token.
// Answer with HTTP 503, not 401.
var ErrKeysUnavailable = errors.New("access token keys are unavailable")

// Refused means that the token is not valid. Answer with HTTP 401 and invalid_token.
type Refused struct {
	// Reason is a name from the contract, for your log only. Do not show it to the sender.
	Reason string
}

func (*Refused) Error() string { return "invalid token" }

type policy struct {
	issuer, audience       string
	allowedKinds           []string
	tenantID, placeID      *string
	clockSkew, maxLifetime int64
}

// Verifier checks access tokens. It is safe for concurrent use.
type Verifier struct {
	policy policy
	keys   *keySource
}

// New refuses settings that it does not understand. It does not use the network.
func New(config Config) (*Verifier, error) {
	var problems []error
	require := func(ok bool, problem string) {
		if !ok {
			problems = append(problems, errors.New("authtoken: "+problem))
		}
	}
	number := func(name string, setting *int64, standard, lowest, highest int64) int64 {
		if setting == nil {
			return standard
		}
		require(lowest <= *setting && *setting <= highest,
			fmt.Sprintf("%s must be from %d to %d", name, lowest, highest))
		return *setting
	}
	isUUID := func(id *string) bool { return id == nil || uuidPattern.MatchString(*id) }

	require(config.Issuer != "", "issuer is required")
	require(config.Audience != "", "audience is required")
	require(len(config.AllowedPrincipalKinds) > 0, "allowed_principal_kinds is required")
	for _, kind := range config.AllowedPrincipalKinds {
		require(slices.Contains(principalKinds, kind), fmt.Sprintf("unknown principal kind %q", kind))
	}
	require(isUUID(config.RequiredTenantID), "required_tenant_id must be a lowercase UUID")
	require(isUUID(config.RequiredPlaceID), "required_place_id must be a lowercase UUID")
	verifier := &Verifier{policy: policy{
		issuer:       config.Issuer,
		audience:     config.Audience,
		allowedKinds: slices.Clone(config.AllowedPrincipalKinds),
		tenantID:     clone(config.RequiredTenantID),
		placeID:      clone(config.RequiredPlaceID),
		clockSkew:    number("clock_skew_secs", config.ClockSkewSecs, 30, 0, 300),
		maxLifetime:  number("max_token_lifetime_secs", config.MaxTokenLifetimeSecs, 3600, 1, 3600),
	}}

	hardTTL := number("jwks_hard_ttl_secs", config.JWKSHardTTLSecs, 3600, 1, 86400)
	refresh := number("jwks_refresh_interval_secs", config.JWKSRefreshIntervalSecs, min(300, hardTTL), 1, hardTTL)
	cooldown := number("unknown_kid_refresh_cooldown_secs", config.UnknownKidRefreshCooldownSecs, 30, 30, 3600)
	verifier.keys = &keySource{
		refreshInterval: time.Duration(refresh) * time.Second,
		hardTTL:         time.Duration(hardTTL) * time.Second,
		cooldown:        time.Duration(cooldown) * time.Second,
	}
	var rootCAs *x509.CertPool
	if config.TLSCAPEM != nil {
		pool, ok := parseCAPEM(*config.TLSCAPEM)
		require(ok, "tls_ca_pem must contain valid PEM-encoded certificates")
		rootCAs = pool
	}
	require((config.JWKS == nil) != (config.JWKSURI == nil), "give either jwks or jwks_uri")
	if config.JWKS != nil {
		set, reason := parseKeySet([]byte(*config.JWKS))
		require(reason == "", "jwks: "+reason)
		verifier.keys.set = set
	}
	if config.JWKSURI != nil {
		require(isAllowedAddress(*config.JWKSURI), "jwks_uri must be an https address")
		verifier.keys.fetch = fetchFrom(*config.JWKSURI, fetchTimeout, rootCAs)
	}
	if len(problems) > 0 {
		return nil, errors.Join(problems...)
	}
	return verifier, nil
}

func parseCAPEM(pem string) (*x509.CertPool, bool) {
	if len(pem) == 0 || len(pem) > maxTLSCAPEMBytes || !strings.Contains(pem, "-----BEGIN CERTIFICATE-----") {
		return nil, false
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM([]byte(pem)) {
		return nil, false
	}
	return pool, true
}

// Verify checks a token and says who is calling. The error is a [*Refused] or
// [ErrKeysUnavailable].
//
// It uses the keys it has and loads new ones in the background. It only waits for the network when
// there are no usable keys: on the first call, or after a long time without calls. It waits for one
// load and not longer than 5 seconds.
func (v *Verifier) Verify(ctx context.Context, token string) (*Claims, error) {
	return v.verifyAt(ctx, token, time.Now().Unix())
}

func (v *Verifier) verifyAt(ctx context.Context, token string, now int64) (*Claims, error) {
	keys, err := v.keys.current(ctx)
	if err != nil {
		return nil, err
	}
	envelope, reason := openEnvelope(token)
	if reason != "" {
		return nil, &Refused{reason}
	}
	key, known := keys[envelope.kid]
	if !known {
		v.keys.refresh()
		return nil, &Refused{"key_unknown"}
	}
	if !envelope.isSignedBy(key) {
		return nil, &Refused{"signature"}
	}
	claims, reason := v.policy.readClaims(envelope, now)
	if reason != "" {
		return nil, &Refused{reason}
	}
	return claims, nil
}

func clone[T any](pointer *T) *T {
	if pointer == nil {
		return nil
	}
	return new(*pointer)
}
