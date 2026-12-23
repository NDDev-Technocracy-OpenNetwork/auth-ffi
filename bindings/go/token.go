package authtoken

import (
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"regexp"
	"slices"
	"strings"
)

const (
	maxTokenBytes    = 8192
	maxScopes        = 64
	thumbprintLength = 43
	thumbprintBytes  = 32
)

var (
	principalKinds = []string{"interactive", "service"}
	uuidPattern    = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	scopePattern   = regexp.MustCompile(`^[\x21\x23-\x5b\x5d-\x7e]+$`)
)

// Claims says who is calling. An optional field that the token does not have is nil, except Scopes
// and AMR which are always non-nil slices (empty when absent).
type Claims struct {
	Issuer        string   `json:"iss"`
	Audience      string   `json:"aud"`
	Subject       string   `json:"sub"`
	ClientID      string   `json:"client_id"`
	TokenID       string   `json:"jti"`
	TokenUse      string   `json:"token_use"`
	PrincipalKind string   `json:"principal_kind"`
	TenantID      string   `json:"tenant_id"`
	PlaceID       *string  `json:"place_id,omitzero"`
	SessionID     *string  `json:"sid,omitzero"`
	MembershipVer *int64   `json:"membership_ver,omitzero"`
	AuthTime      *int64   `json:"auth_time,omitzero"`
	IssuedAt      int64    `json:"iat"`
	NotBefore     int64    `json:"nbf"`
	ExpiresAt     int64    `json:"exp"`
	Scopes        []string `json:"scopes"`
	AMR           []string `json:"amr"`
	CnfJkt        *string  `json:"cnf_jkt,omitzero"`
	KeyID         string   `json:"kid"`
}

// envelope is a token whose text and header are in order. Nothing in it is trusted yet.
type envelope struct {
	alg       algorithm
	kid       string
	signed    []byte
	signature []byte
	payload   []byte
}

// openEnvelope is rules T1 to T3 and H1 to H4.
func openEnvelope(token string) (*envelope, string) {
	if len(token) == 0 || len(token) > maxTokenBytes {
		return nil, "token_size"
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 || slices.Contains(parts, "") {
		return nil, "token_format"
	}
	header, headerOK := decodePart(parts[0])
	payload, payloadOK := decodePart(parts[1])
	signature, signatureOK := decodePart(parts[2])
	if !headerOK || !payloadOK || !signatureOK {
		return nil, "token_encoding"
	}

	fields, ok := parseObject(header, true)
	if !ok {
		return nil, "header_json"
	}
	typ, typOK := readString(fields["typ"])
	algName, algNameOK := readString(fields["alg"])
	kid, kidOK := readString(fields["kid"])
	alg, algOK := parseAlgorithm(algName)
	var check checker
	check.require(len(fields) == 3 && typOK && algNameOK && kidOK, "header_fields")
	check.require(typ == "at+jwt", "header_typ")
	check.require(algOK, "header_alg")
	check.require(kidPattern.MatchString(kid), "header_kid")
	if check.reason != "" {
		return nil, check.reason
	}
	return &envelope{
		alg:       alg,
		kid:       kid,
		signed:    []byte(parts[0] + "." + parts[1]),
		signature: signature,
		payload:   payload,
	}, ""
}

// isSignedBy is rule K2. The key's algorithm must match the header algorithm.
// For Ed25519, crypto/ed25519 checks S but accepts a point of small order as R.
// For ML-DSA-44 and ML-DSA-65, verification runs in FIPS 204 pure mode with empty context.
func (e *envelope) isSignedBy(key publicKey) bool {
	if e.alg != key.alg {
		return false
	}
	switch key.alg {
	case algEd25519:
		return len(e.signature) == ed25519.SignatureSize && !isSmallOrder(e.signature[:32]) &&
			ed25519.Verify(key.ed25519, e.signed, e.signature)
	case algMLDSA44:
		return len(e.signature) == mldsa.MLDSA44SignatureSize &&
			mldsa.Verify(key.mldsa, e.signed, e.signature, nil) == nil
	case algMLDSA65:
		return len(e.signature) == mldsa.MLDSA65SignatureSize &&
			mldsa.Verify(key.mldsa, e.signed, e.signature, nil) == nil
	default:
		return false
	}
}

// readClaims is rules C1 to C15, D1 to D6 and P1 to P3. It is called after the signature check.
func (p *policy) readClaims(e *envelope, now int64) (*Claims, string) {
	fields, ok := parseObject(e.payload, true)
	if !ok {
		return nil, "payload_json"
	}

	var c checker
	text := func(name string) string { return value(field(&c, fields, name, true, readString)) }
	identifier := func(name string, required bool) *string {
		return field(&c, fields, name, required, fitting(isIdentifier))
	}
	integer := func(name string, required bool) *int64 {
		return field(&c, fields, name, required, readInteger)
	}

	claims := &Claims{KeyID: e.kid}
	claims.Issuer = text("iss")
	c.require(claims.Issuer == p.issuer, "iss_mismatch")
	claims.Audience = text("aud")
	c.require(claims.Audience == p.audience, "aud_mismatch")
	claims.TokenUse = text("token_use")
	c.require(claims.TokenUse == "access", "token_use_mismatch")
	claims.PrincipalKind = text("principal_kind")
	c.require(slices.Contains(principalKinds, claims.PrincipalKind), "principal_kind_unknown")
	person, service := claims.PrincipalKind == "interactive", claims.PrincipalKind == "service"

	claims.ClientID = value(identifier("client_id", true))
	claims.TokenID = value(identifier("jti", true))
	claims.Subject = value(identifier("sub", true))
	c.require(subjectFits(claims), "sub_kind_mismatch")
	claims.TenantID = value(field(&c, fields, "tenant_id", true, fitting(uuidPattern.MatchString)))
	claims.PlaceID = field(&c, fields, "place_id", !service, fitting(uuidPattern.MatchString))
	_, hasSession := fields["sid"]
	c.require(!service || !hasSession, "sid_forbidden")
	claims.SessionID = identifier("sid", !service)
	claims.MembershipVer = integer("membership_ver", person)
	claims.Scopes = value(field(&c, fields, "scopes", service, listOfScopes))
	claims.AMR = value(field(&c, fields, "amr", false, listOfIdentifiers))
	claims.AuthTime = integer("auth_time", person)
	claims.IssuedAt = value(integer("iat", true))
	claims.NotBefore = value(integer("nbf", true))
	claims.ExpiresAt = value(integer("exp", true))
	claims.CnfJkt = field(&c, fields, "cnf", false, readCnfJkt)

	if claims.Scopes == nil {
		claims.Scopes = []string{}
	}
	if claims.AMR == nil {
		claims.AMR = []string{}
	}

	latest, earliest := now+p.clockSkew, now-p.clockSkew
	c.require(claims.IssuedAt <= claims.NotBefore && claims.NotBefore < claims.ExpiresAt, "time_order")
	c.require(claims.ExpiresAt-claims.IssuedAt <= p.maxLifetime, "lifetime")
	c.require(claims.IssuedAt <= latest, "iat_in_future")
	c.require(claims.NotBefore <= latest, "nbf_in_future")
	c.require(claims.ExpiresAt > earliest, "expired")
	c.require(claims.AuthTime == nil || *claims.AuthTime <= latest, "auth_time_in_future")

	c.require(slices.Contains(p.allowedKinds, claims.PrincipalKind), "principal_kind_not_allowed")
	c.require(p.tenantID == nil || claims.TenantID == *p.tenantID, "tenant_id_mismatch")
	c.require(p.placeID == nil || claims.PlaceID != nil && *claims.PlaceID == *p.placeID, "place_id_mismatch")
	if c.reason != "" {
		return nil, c.reason
	}
	return claims, ""
}

// subjectFits is rule C6.
func subjectFits(claims *Claims) bool {
	if claims.PrincipalKind == "service" {
		return claims.Subject == "service:"+claims.ClientID
	}
	return !strings.HasPrefix(claims.Subject, "service:")
}

// readCnfJkt is rule C15: {"jkt": "<43-char canonical base64url SHA-256 thumbprint>"}, no other fields.
func readCnfJkt(raw jsontext.Value) (string, bool) {
	if raw.Kind() != '{' {
		return "", false
	}
	var cnf object
	if json.Unmarshal(raw, &cnf) != nil || len(cnf) != 1 {
		return "", false
	}
	jktRaw, present := cnf["jkt"]
	if !present {
		return "", false
	}
	jkt, ok := readString(jktRaw)
	if !ok || len(jkt) != thumbprintLength {
		return "", false
	}
	decoded, ok := decodePart(jkt)
	return jkt, ok && len(decoded) == thumbprintBytes
}

func isIdentifier(text string) bool {
	isControl := func(r rune) bool { return r < 0x20 || r == 0x7f }
	return text != "" && strings.Trim(text, " ") == text && !strings.ContainsFunc(text, isControl)
}

func fitting(fits func(string) bool) func(jsontext.Value) (string, bool) {
	return func(raw jsontext.Value) (string, bool) {
		text, ok := readString(raw)
		return text, ok && fits(text)
	}
}

func listOfScopes(raw jsontext.Value) ([]string, bool) {
	scopes, ok := readStrings(raw, scopePattern.MatchString)
	return scopes, ok && len(scopes) <= maxScopes
}

func listOfIdentifiers(raw jsontext.Value) ([]string, bool) {
	return readStrings(raw, isIdentifier)
}

func value[T any](pointer *T) (result T) {
	if pointer != nil {
		result = *pointer
	}
	return result
}
