package aauth

import (
	"crypto"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// ErrUnknownKey is ParseJWT's error for a kid its issuer does not publish.
var ErrUnknownKey = errors.New("not signed by a key its issuer publishes")

// ParseJWT verifies the signature of compact JWT raw: one signature, the
// header's typ, and the key keyFor returns for the header's kid (nil for a
// kid it doesn't know; an error, answered as ErrUnavailable, when it can't
// tell) under the header's alg, which must be one of SupportedAlgs and fit
// the key. The claims are returned unvalidated: each token type checks its
// own.
func ParseJWT(raw, typ string, keyFor func(kid string) (crypto.PublicKey, error)) (jwt.Token, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("not a single-signature JWS")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	if got, _ := hdr.Type(); got != typ {
		return nil, fmt.Errorf("typ is %q, not %s", got, typ)
	}
	alg, _ := hdr.Algorithm()
	if !slices.Contains(SupportedAlgs, alg.String()) {
		return nil, fmt.Errorf("%w: %q", errUnsupportedAlg, alg)
	}
	kid, _ := hdr.KeyID()
	pub, err := keyFor(kid)
	if err != nil {
		return nil, fmt.Errorf("%w: the issuer's keys: %w", ErrUnavailable, err)
	}
	if pub == nil {
		return nil, ErrUnknownKey
	}
	if !algKeys[alg.String()](pub) {
		return nil, fmt.Errorf("%w: a %T key cannot sign %s", errKeyMismatch, pub, alg)
	}
	tok, err := jwt.Parse([]byte(raw), jwt.WithKey(alg, pub), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	return tok, nil
}

// CnfJWK is tok's cnf.jwk: the key the token is bound to.
func CnfJWK(tok jwt.Token) (JWK, error) {
	cnf, _ := tok.Field("cnf")
	m, ok := cnf.(map[string]any)
	if !ok {
		return JWK{}, errors.New("no cnf")
	}
	b, err := json.Marshal(m["jwk"])
	if err != nil {
		return JWK{}, errors.New("cnf.jwk unreadable")
	}
	var key JWK
	if err := json.Unmarshal(b, &key); err != nil || key.Absent() {
		return JWK{}, errors.New("no cnf.jwk")
	}
	return key, nil
}
