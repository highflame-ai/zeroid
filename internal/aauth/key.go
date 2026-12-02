package aauth

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"os"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// SigningKey is one AAuth role's Ed25519 key: it signs that role's tokens
// and requests, and is published only at that role's jwks_uri. Retired keys
// are earlier ones, published and accepted until the tokens they signed have
// expired, so a key can be replaced without invalidating every outstanding
// token at once.
type SigningKey struct {
	Priv    ed25519.PrivateKey
	JWK     JWK   // public, with kid, use and alg
	retired []JWK // public, with kid, use and alg
}

// LoadSigningKeys loads a role's signing key and its retired keys, paired
// with retiredIDs by position.
func LoadSigningKeys(path, kid string, retiredPaths, retiredIDs []string) (*SigningKey, error) {
	if path == "" {
		return nil, errors.New("signing_key_path is required")
	}
	if len(retiredIDs) > len(retiredPaths) {
		return nil, errors.New("more retired_signing_key_ids than retired_signing_key_paths")
	}
	k, err := LoadSigningKey(path, kid)
	if err != nil {
		return nil, err
	}
	for i, p := range retiredPaths {
		kid := ""
		if i < len(retiredIDs) {
			kid = retiredIDs[i]
		}
		if err := k.AddRetired(p, kid); err != nil {
			return nil, err
		}
	}
	return k, nil
}

// LoadSigningKey reads a PKCS#8 PEM Ed25519 private key. kid defaults to the
// key's RFC 7638 thumbprint.
func LoadSigningKey(path, kid string) (*SigningKey, error) {
	priv, _, err := readEd25519PEM(path, "the AAuth signing key", false)
	if err != nil {
		return nil, err
	}
	jwk, err := publishedJWK(priv.Public().(ed25519.PublicKey), kid)
	if err != nil {
		return nil, err
	}
	return &SigningKey{Priv: priv, JWK: jwk}, nil
}

// AddRetired publishes and accepts a retired signing key: a PEM file holding
// its PKCS#8 private key or its PKIX public key (only the public half is
// kept). kid defaults to its RFC 7638 thumbprint, and must be the kid the
// key signed with.
func (k *SigningKey) AddRetired(path, kid string) error {
	_, pub, err := readEd25519PEM(path, "the retired AAuth signing key "+path, true)
	if err != nil {
		return err
	}
	jwk, err := publishedJWK(pub, kid)
	if err != nil {
		return err
	}
	jkt, err := jwk.Thumbprint()
	if err != nil {
		return err
	}
	for _, have := range k.Published() {
		if hj, _ := have.Thumbprint(); have.Kid() == jwk.Kid() || hj == jkt {
			return fmt.Errorf("the retired AAuth signing key %s repeats a published key or kid %q", path, jwk.Kid())
		}
	}
	k.retired = append(k.retired, jwk)
	return nil
}

// readEd25519PEM reads an Ed25519 key from a PEM file: a PKCS#8 private key,
// or with allowPublic a PKIX public key (priv is then nil). what names the
// key in errors.
func readEd25519PEM(path, what string, allowPublic bool) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", what, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, nil, fmt.Errorf("%s is not PEM", what)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil && allowPublic {
		if pub, perr := x509.ParsePKIXPublicKey(block.Bytes); perr == nil {
			parsed, err = pub, nil
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("parsing %s: %w", what, err)
	}
	switch key := parsed.(type) {
	case ed25519.PrivateKey:
		return key, key.Public().(ed25519.PublicKey), nil
	case ed25519.PublicKey:
		return nil, key, nil
	}
	return nil, nil, fmt.Errorf("%s is %T, not Ed25519", what, parsed)
}

func publishedJWK(pub ed25519.PublicKey, kid string) (JWK, error) {
	jwk := Ed25519JWK(pub)
	if kid == "" {
		var err error
		if kid, err = jwk.Thumbprint(); err != nil {
			return JWK{}, err
		}
	}
	return jwk.WithID(kid, "sig"), nil
}

// JWKS is the document served at the role's jwks_uri: the current key, then
// the retired ones. Every key carries alg, as the profile requires of a JWKS
// AAuth reads.
func (k *SigningKey) JWKS() map[string]any {
	return map[string]any{"keys": k.Published()}
}

// Published is the current key, then the retired ones.
func (k *SigningKey) Published() []JWK { return append([]JWK{k.JWK}, k.retired...) }

// PublicKeyFor returns the published key a token's kid names.
func (k *SigningKey) PublicKeyFor(kid string) (ed25519.PublicKey, bool) {
	for _, j := range k.Published() {
		if j.Kid() == kid {
			pub, err := j.PublicKey()
			if err != nil {
				return nil, false
			}
			return pub.(ed25519.PublicKey), true
		}
	}
	return nil, false
}

// SignJWT signs claims as a JWT of type typ with the current key (alg
// Ed25519, kid in the header).
func (k *SigningKey) SignJWT(typ string, claims map[string]any) (string, error) {
	tok := jwt.New()
	for name, v := range claims {
		if err := tok.Set(name, v); err != nil {
			return "", fmt.Errorf("%s claim %s: %w", typ, name, err)
		}
	}
	hdrs := jws.NewHeaders()
	_ = hdrs.Set(jws.KeyIDKey, k.JWK.Kid())
	_ = hdrs.Set(jws.TypeKey, typ)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSAEd25519(), k.Priv, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		return "", fmt.Errorf("signing the %s: %w", typ, err)
	}
	return string(signed), nil
}
