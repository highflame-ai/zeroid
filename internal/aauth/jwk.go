// Package aauth is the AAuth core shared by ZeroID's AAuth roles: HTTP
// message signatures under the AAuth profile, JWKs and the algorithm table,
// and the protocol's problem+json error responses. The roles live in
// subpackages (agentprovider) and reach no further into each other than this.
//
// Spec baseline: the AAuth protocol and bootstrap editor's drafts linked from
// aauth.dev, and draft-hardt-httpbis-signature-key-09.
package aauth

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"encoding/json/v2"
	"errors"
	"fmt"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// Algorithm identifiers (fully specified, per the AAuth signature profile).
// Every party must support Ed25519; ES256 is a SHOULD; the profile allows any
// other fully specified asymmetric one, so a party that uses ES384 or RS256
// must know its peers accept it. The polymorphic EdDSA identifier is refused.
const (
	AlgEd25519 = "Ed25519"
	AlgES256   = "ES256"
	AlgES384   = "ES384"
	AlgRS256   = "RS256"
)

// SupportedAlgs is the exact set this server verifies, in the order it
// advertises them in Accept-Signature-Alg. Each has an entry in algKeys.
var SupportedAlgs = []string{AlgEd25519, AlgES256, AlgES384, AlgRS256}

// algKeys is AAuth's algorithm rule, the one thing this file decides: the
// algs a request may use, and the key type each needs. Parsing keys and
// verifying signatures is jwx's (jwk, jws/jwsbb). Supporting another
// algorithm is an entry here and in SupportedAlgs, once jwx implements it.
var algKeys = map[string]func(crypto.PublicKey) bool{
	AlgEd25519: func(k crypto.PublicKey) bool { _, ok := k.(ed25519.PublicKey); return ok },
	AlgES256:   onCurve(elliptic.P256()),
	AlgES384:   onCurve(elliptic.P384()),
	AlgRS256: func(k crypto.PublicKey) bool {
		pub, ok := k.(*rsa.PublicKey)
		return ok && domain.AgentRSAKeySizeOK(pub)
	},
}

func onCurve(c elliptic.Curve) func(crypto.PublicKey) bool {
	return func(k crypto.PublicKey) bool {
		ec, ok := k.(*ecdsa.PublicKey)
		return ok && ec.Curve == c
	}
}

// errUnsupportedAlg marks an alg the profile does not support, answered
// unsupported_algorithm; any other key failure, errKeyMismatch included, is
// invalid_key.
var (
	errUnsupportedAlg = errors.New("unsupported algorithm")
	errKeyMismatch    = errors.New("key does not match its alg")
)

// JWK is a public key as AAuth carries it: in an hwk Signature-Key, a token's
// cnf.jwk, a request body or a JWKS. The key itself is a jwx key holding only
// its key members; alg, kid and use are kept beside it. A key that did not
// parse is kept with its error, which PublicKey and Thumbprint return, so a
// request with a bad key is refused as invalid_key rather than as a bad body.
type JWK struct {
	key           jwk.Key // public key members only; nil when absent or unparseable
	err           error   // why the key did not parse
	alg, kid, use string
}

// Absent reports a JWK with nothing in it (no cnf.jwk, for one).
func (k JWK) Absent() bool { return k.key == nil && k.err == nil }

// Alg is the key's alg member.
func (k JWK) Alg() string { return k.alg }

// Kid is the key's kid member.
func (k JWK) Kid() string { return k.kid }

// UnmarshalJSON parses a JWK. Only the public key and its alg, kid and use
// are kept: a private part (d) or any other member is dropped, so it never
// reaches a token's cnf or a JWKS.
func (k *JWK) UnmarshalJSON(b []byte) error {
	*k = JWK{}
	if string(b) == "null" {
		return nil
	}
	var meta struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Use string `json:"use"`
	}
	if err := json.Unmarshal(b, &meta); err != nil {
		return err
	}
	k.alg, k.kid, k.use = meta.Alg, meta.Kid, meta.Use
	parsed, err := jwk.ParseKey(b)
	if err != nil {
		k.err = err
		return nil
	}
	if k.key, k.err = publicMembers(parsed); k.err == nil {
		k.err = canonical(b, k.key)
	}
	return nil
}

// keyMembers are the JWK members that encode a key (RFC 7517, 7518, 8037).
var keyMembers = []string{"kty", "crv", "x", "y", "n", "e", "k", "pub"}

// canonical checks that the key members in b are exactly key's canonical
// encoding: no base64 padding or spare bits, and no member the key type does
// not have (y on an OKP key). A lax encoding would let one key arrive in
// several spellings, which another implementation reading the members as
// written could see as different keys.
func canonical(b []byte, key jwk.Key) error {
	var in, canon map[string]any
	cb, err := json.Marshal(key)
	if err != nil {
		return err
	}
	if json.Unmarshal(b, &in) != nil || json.Unmarshal(cb, &canon) != nil {
		return errors.New("unreadable key")
	}
	for _, name := range keyMembers {
		if in[name] != canon[name] {
			return fmt.Errorf("member %s is not the key's canonical encoding", name)
		}
	}
	return nil
}

// MarshalJSON writes the key members, then alg, kid and use when set.
func (k JWK) MarshalJSON() ([]byte, error) {
	if k.key == nil {
		return []byte("null"), nil
	}
	b, err := json.Marshal(k.key)
	if err != nil {
		return nil, err
	}
	m := map[string]any{}
	if err := json.Unmarshal(b, &m); err != nil {
		return nil, err
	}
	for name, v := range map[string]string{"alg": k.alg, "kid": k.kid, "use": k.use} {
		if v != "" {
			m[name] = v
		}
	}
	// Sorted, as v1 wrote it: one key, one spelling.
	return json.Marshal(m, json.Deterministic(true))
}

// publicMembers rebuilds key from its raw public key, so the result has the
// key members alone: no private part and none of the members it arrived with.
func publicMembers(key jwk.Key) (jwk.Key, error) {
	raw, err := jwk.PublicRawKeyOf(key)
	if err != nil {
		return nil, err
	}
	return jwk.Import[jwk.Key](raw)
}

// PublicKey returns the key, after checking that alg is one AAuth supports
// and the key is a well-formed key of the type it needs.
func (k JWK) PublicKey() (crypto.PublicKey, error) {
	matches, ok := algKeys[k.alg]
	switch {
	case k.alg == "":
		return nil, fmt.Errorf("%w: alg is absent", errUnsupportedAlg)
	case !ok:
		return nil, fmt.Errorf("%w: %q", errUnsupportedAlg, k.alg)
	case k.err != nil:
		return nil, fmt.Errorf("%w: %v", errKeyMismatch, k.err)
	case k.key == nil:
		return nil, fmt.Errorf("%w: no key", errKeyMismatch)
	}
	pub, err := jwk.Export[crypto.PublicKey](k.key)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errKeyMismatch, err)
	}
	if !matches(pub) {
		return nil, fmt.Errorf("%w: a %T key cannot sign %s", errKeyMismatch, pub, k.alg)
	}
	return pub, nil
}

// JWKSPublicKey is the public key of a JWK a party publishes in its key set
// (a resource's, a remote Agent Provider's), read as PublicKey reads any
// AAuth key: its alg must be present, supported, and agree with its kty and
// crv (signature profile, "Signature Algorithms").
func JWKSPublicKey(key jwk.Key) (crypto.PublicKey, error) {
	raw, err := json.Marshal(key)
	if err != nil {
		return nil, err
	}
	var k JWK
	if err := json.Unmarshal(raw, &k); err != nil {
		return nil, err
	}
	return k.PublicKey()
}

// Thumbprint is the RFC 7638 SHA-256 thumbprint, base64url without padding.
// Only the key members take part, so alg, kid and use never change it: the
// same key has the same thumbprint in cnf.jwk, in a DPoP proof and in an hwk
// header. It is the DPoP package's, so the bridge compares a DPoP proof's key
// and an agent token's cnf key by one implementation.
func (k JWK) Thumbprint() (string, error) {
	if k.err != nil {
		return "", fmt.Errorf("%w: %v", errKeyMismatch, k.err)
	}
	if k.key == nil {
		return "", fmt.Errorf("%w: no key", errKeyMismatch)
	}
	return dpop.JKT(k.key)
}

// PublicJWK is k without the members that name or scope a key, as carried in
// cnf.jwk: the key and its alg.
func (k JWK) PublicJWK() JWK { return JWK{key: k.key, err: k.err, alg: k.alg} }

// WithID is k published under kid for use.
func (k JWK) WithID(kid, use string) JWK { k.kid, k.use = kid, use; return k }

// NewJWK returns the JWK of public key pub for alg; PublicKey checks that
// the two fit.
func NewJWK(pub crypto.PublicKey, alg string) JWK {
	key, err := jwk.Import[jwk.Key](pub)
	return JWK{key: key, err: err, alg: alg}
}

// AlgFor is the supported algorithm for pub's key type, or "".
func AlgFor(pub crypto.PublicKey) string {
	for _, alg := range SupportedAlgs {
		if algKeys[alg](pub) {
			return alg
		}
	}
	return ""
}
