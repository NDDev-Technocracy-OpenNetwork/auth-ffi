package authtoken

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"encoding/base64"
	"encoding/hex"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"maps"
	"math/big"
	"regexp"
	"slices"
)

const (
	maxKeySetBytes = 262144
	maxKeys        = 64
)

type algorithm uint8

const (
	algEd25519 algorithm = iota + 1
	algMLDSA44
	algMLDSA65
)

func parseAlgorithm(name string) (algorithm, bool) {
	switch name {
	case "EdDSA", "Ed25519":
		return algEd25519, true
	case "ML-DSA-44":
		return algMLDSA44, true
	case "ML-DSA-65":
		return algMLDSA65, true
	default:
		return 0, false
	}
}

type publicKey struct {
	alg     algorithm
	ed25519 ed25519.PublicKey
	mldsa   *mldsa.PublicKey
}

func (k publicKey) equal(other publicKey) bool {
	if k.alg != other.alg {
		return false
	}
	switch k.alg {
	case algEd25519:
		return k.ed25519.Equal(other.ed25519)
	case algMLDSA44, algMLDSA65:
		return k.mldsa.Equal(other.mldsa)
	default:
		return false
	}
}

var (
	kidPattern   = regexp.MustCompile(`^[A-Za-z0-9._-]{1,64}$`)
	privateParts = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}
	base64url    = base64.RawURLEncoding

	// The field and the constant of the curve: p = 2^255 - 19, d = -121665/121666.
	fieldPrime = new(big.Int).Sub(new(big.Int).Lsh(big.NewInt(1), 255), big.NewInt(19))
	curveD     = new(big.Int).Mod(new(big.Int).Mul(big.NewInt(-121665),
		new(big.Int).ModInverse(big.NewInt(121666), fieldPrime)), fieldPrime)

	// Every encoding of a point of small order, without the sign bit. crypto/ed25519 accepts them,
	// and with such a key anybody can produce a signature.
	smallOrder = []string{
		"0000000000000000000000000000000000000000000000000000000000000000",
		"0100000000000000000000000000000000000000000000000000000000000000",
		"26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
		"c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
		"ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
		"eeffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
	}
)

type keySet struct {
	keys       map[string]publicKey
	generation *int64
}

// parseKeySet reads a JWK Set by rules S1 to S7. A broken rule refuses the whole set.
func parseKeySet(text []byte) (*keySet, string) {
	if len(text) > maxKeySetBytes {
		return nil, "jwks_json"
	}
	document, ok := parseObject(text, false)
	if !ok {
		return nil, "jwks_json"
	}

	var entries []object
	list := document["keys"]
	if list.Kind() != '[' || json.Unmarshal(list, &entries) != nil ||
		len(entries) == 0 || len(entries) > maxKeys || slices.ContainsFunc(entries, isNull) {
		return nil, "jwks_structure"
	}
	var check checker
	set := &keySet{
		keys:       map[string]publicKey{},
		generation: field(&check, document, "generation", false, readInteger),
	}
	if check.reason != "" {
		return nil, "jwks_structure"
	}

	for _, entry := range entries {
		for _, part := range privateParts {
			if _, present := entry[part]; present {
				return nil, "jwks_private_key"
			}
		}
	}

	type parsedEntry struct {
		kid string
		key publicKey
	}
	var parsed []parsedEntry
	for _, entry := range entries {
		alg, keep := keyAlgorithm(entry)
		if !keep {
			continue
		}
		kid, _ := readString(entry["kid"])
		if !kidPattern.MatchString(kid) {
			return nil, "jwks_invalid_key"
		}
		key, ok := parsePublicKey(alg, entry)
		if !ok {
			return nil, "jwks_invalid_key"
		}
		parsed = append(parsed, parsedEntry{kid: kid, key: key})
	}
	for _, item := range parsed {
		if _, dup := set.keys[item.kid]; dup {
			return nil, "jwks_duplicate_kid"
		}
		set.keys[item.kid] = item.key
	}
	if len(set.keys) == 0 {
		return nil, "jwks_no_key"
	}
	return set, ""
}

func isNull(entry object) bool { return entry == nil }

// keyAlgorithm is rule S4: other keys are skipped, not refused.
func keyAlgorithm(entry object) (algorithm, bool) {
	oneOf := func(name string, required bool, allowed ...string) bool {
		value, present := entry[name]
		text, ok := readString(value)
		return !present && !required || ok && slices.Contains(allowed, text)
	}
	usage, present := entry["key_ops"]
	operations, opsOK := readStrings(usage, func(string) bool { return true })
	if !oneOf("use", false, "sig") || (present && (!opsOK || !slices.Equal(operations, []string{"verify"}))) {
		return 0, false
	}
	kty, ok := readString(entry["kty"])
	if !ok {
		return 0, false
	}
	switch kty {
	case "OKP":
		if oneOf("crv", true, "Ed25519") && oneOf("alg", false, "EdDSA", "Ed25519") {
			return algEd25519, true
		}
	case "AKP":
		algName, hasAlg := readString(entry["alg"])
		if !hasAlg {
			return 0, false
		}
		switch algName {
		case "ML-DSA-44":
			return algMLDSA44, true
		case "ML-DSA-65":
			return algMLDSA65, true
		}
	}
	return 0, false
}

// parsePublicKey is rule S5 for the public key material of an Ed25519 or ML-DSA key.
func parsePublicKey(alg algorithm, entry object) (publicKey, bool) {
	switch alg {
	case algEd25519:
		x, ok := readString(entry["x"])
		if !ok {
			return publicKey{}, false
		}
		raw, ok := decodePart(x)
		if !ok || !isStrongKey(raw) {
			return publicKey{}, false
		}
		return publicKey{alg: algEd25519, ed25519: ed25519.PublicKey(raw)}, true
	case algMLDSA44:
		return parseMLDSAPublicKey(algMLDSA44, mldsa.MLDSA44(), entry)
	case algMLDSA65:
		return parseMLDSAPublicKey(algMLDSA65, mldsa.MLDSA65(), entry)
	default:
		return publicKey{}, false
	}
}

func parseMLDSAPublicKey(alg algorithm, params mldsa.Parameters, entry object) (publicKey, bool) {
	pub, ok := readString(entry["pub"])
	if !ok {
		return publicKey{}, false
	}
	raw, ok := decodePart(pub)
	if !ok || len(raw) != params.PublicKeySize() {
		return publicKey{}, false
	}
	pk, err := mldsa.NewPublicKey(params, raw)
	if err != nil {
		return publicKey{}, false
	}
	return publicKey{alg: alg, mldsa: pk}, true
}

// mayBeReplacedBy keeps an older edition of the set from coming back.
func (s *keySet) mayBeReplacedBy(next *keySet) bool {
	switch {
	case s.generation == nil:
		return true
	case next.generation == nil:
		return false
	case *next.generation == *s.generation:
		return maps.EqualFunc(s.keys, next.keys, func(a, b publicKey) bool { return a.equal(b) })
	default:
		return *next.generation > *s.generation
	}
}

// decodePart is rule T3. The decoder skips line breaks and ignores loose bits, so the result is
// encoded again and compared.
func decodePart(text string) ([]byte, bool) {
	data, err := base64url.DecodeString(text)
	return data, err == nil && base64url.EncodeToString(data) == text
}

func isSmallOrder(point []byte) bool {
	unsigned := bytes.Clone(point)
	unsigned[len(unsigned)-1] &= 0x7f
	return slices.Contains(smallOrder, hex.EncodeToString(unsigned))
}

// isStrongKey is the part of rule S5 about x: 32 bytes, the canonical encoding of a point of the
// curve, and not a point of small order. crypto/ed25519 checks none of this in advance.
func isStrongKey(key []byte) bool {
	if len(key) != ed25519.PublicKeySize || isSmallOrder(key) {
		return false
	}
	bigEndian := bytes.Clone(key)
	slices.Reverse(bigEndian)
	bigEndian[0] &= 0x7f
	y := new(big.Int).SetBytes(bigEndian)
	if y.Cmp(fieldPrime) >= 0 {
		return false
	}
	// A point with this y exists if x^2 = (y^2 - 1) / (d*y^2 + 1) is a square, and a quotient is a
	// square exactly when the product is.
	square := new(big.Int).Mul(y, y)
	numerator := new(big.Int).Sub(square, big.NewInt(1))
	denominator := new(big.Int).Mul(curveD, square)
	denominator.Add(denominator, big.NewInt(1))
	product := numerator.Mul(numerator, denominator)
	return big.Jacobi(product.Mod(product, fieldPrime), fieldPrime) == 1
}

// checker keeps the first broken rule: the contract fixes the order of the checks.
type checker struct{ reason string }

func (c *checker) require(ok bool, reason string) {
	if !ok && c.reason == "" {
		c.reason = reason
	}
}

// field reads one field. Without a valid value it returns nil and notes the reason.
func field[T any](c *checker, from object, name string, required bool, read func(jsontext.Value) (T, bool)) *T {
	raw, present := from[name]
	if !present {
		c.require(!required, name+"_missing")
		return nil
	}
	value, ok := read(raw)
	c.require(ok, name+"_invalid")
	if !ok {
		return nil
	}
	return &value
}
