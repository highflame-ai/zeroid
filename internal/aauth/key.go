package aauth

import (
	"bytes"
	"crypto"
	"errors"
	"fmt"
	"os"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jws/jwsbb"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// SigningKey is one AAuth role's signing key: it signs that role's tokens
// and requests, and is published at that role's jwks_uri. Its algorithm is
// the key's own (any of SupportedAlgs), so a new algorithm is an entry in
// the algorithm table, not a code change here. Retired keys are earlier
// ones, published and accepted until the tokens they signed have expired,
// so a key can be replaced without invalidating every outstanding token at
// once.
type SigningKey struct {
	priv    crypto.Signer
	alg     jwa.SignatureAlgorithm // the current key's, from its JWK
	JWK     JWK                    // public, with kid, use and alg
	retired []JWK                  // public, with kid, use and alg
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

// LoadSigningKey reads a private key: a JWK, or a PKCS#8 PEM. Its algorithm
// is the JWK's alg, else the one SupportedAlgs names for its key type. kid
// defaults to the JWK's kid, else the key's RFC 7638 thumbprint.
func LoadSigningKey(path, kid string) (*SigningKey, error) {
	key, err := readKey(path, "the AAuth signing key")
	if err != nil {
		return nil, err
	}
	k, err := signingKeyOf(key, kid)
	if err != nil {
		return nil, fmt.Errorf("the AAuth signing key %s: %w", path, err)
	}
	return k, nil
}

// NewSigningKey is the signing key priv, of a key type SupportedAlgs
// names. kid defaults to its RFC 7638 thumbprint.
func NewSigningKey(priv crypto.Signer, kid string) (*SigningKey, error) {
	key, err := jwk.Import[jwk.Key](priv)
	if err != nil {
		return nil, err
	}
	return signingKeyOf(key, kid)
}

func signingKeyOf(key jwk.Key, kid string) (*SigningKey, error) {
	priv, err := jwk.Export[crypto.Signer](key)
	if err != nil {
		return nil, fmt.Errorf("not a private key: %w", err)
	}
	pub, err := publishedJWK(key, kid)
	if err != nil {
		return nil, err
	}
	alg, ok := jwa.LookupSignatureAlgorithm(pub.Alg())
	if !ok {
		return nil, fmt.Errorf("%w: %q", errUnsupportedAlg, pub.Alg())
	}
	return &SigningKey{priv: priv, alg: alg, JWK: pub}, nil
}

// AddRetired publishes and accepts a retired signing key: a file holding
// its private or public key, as a JWK or PEM (only the public half is
// kept). kid defaults to the JWK's kid, else its RFC 7638 thumbprint, and
// must be the kid the key signed with.
func (k *SigningKey) AddRetired(path, kid string) error {
	key, err := readKey(path, "the retired AAuth signing key "+path)
	if err != nil {
		return err
	}
	pub, err := publishedJWK(key, kid)
	if err != nil {
		return fmt.Errorf("the retired AAuth signing key %s: %w", path, err)
	}
	jkt, err := pub.Thumbprint()
	if err != nil {
		return err
	}
	for _, have := range k.published() {
		if hj, _ := have.Thumbprint(); have.Kid() == pub.Kid() || hj == jkt {
			return fmt.Errorf("the retired AAuth signing key %s repeats a published key or kid %q", path, pub.Kid())
		}
	}
	k.retired = append(k.retired, pub)
	return nil
}

// readKey parses the key in path, a JWK or PEM (jwx's parser for both).
func readKey(path, what string) (jwk.Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("reading %s: %w", what, err)
	}
	key, err := jwk.ParseKey(raw, jwk.WithX509(!bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))))
	if err != nil {
		return nil, fmt.Errorf("parsing %s: %w", what, err)
	}
	return key, nil
}

// publishedJWK is key's public half as published: with its algorithm (the
// key's alg member, else the supported one for its type) and kid (kid, else
// the key's, else its thumbprint).
func publishedJWK(key jwk.Key, kid string) (JWK, error) {
	pubKey, err := jwk.PublicKeyOf(key)
	if err != nil {
		return JWK{}, err
	}
	pub, err := jwk.Export[crypto.PublicKey](pubKey)
	if err != nil {
		return JWK{}, err
	}
	alg := ""
	if a, ok := key.Algorithm(); ok {
		alg = a.String()
	}
	if alg == "" {
		alg = AlgFor(pub)
	}
	j := NewJWK(pub, alg)
	if _, err := j.PublicKey(); err != nil {
		return JWK{}, err
	}
	if kid == "" {
		kid, _ = key.KeyID()
	}
	if kid == "" {
		if kid, err = j.Thumbprint(); err != nil {
			return JWK{}, err
		}
	}
	return j.WithID(kid, "sig"), nil
}

// JWKS is the document served at the role's jwks_uri: the current key, then
// the retired ones. Every key carries alg, as the profile requires of a JWKS
// AAuth reads.
func (k *SigningKey) JWKS() map[string]any {
	return map[string]any{"keys": k.published()}
}

// published is the current key, then the retired ones.
func (k *SigningKey) published() []JWK { return append([]JWK{k.JWK}, k.retired...) }

// KeyFor returns the published key a token's kid names, nil for one it
// doesn't publish: ParseJWT's key lookup.
func (k *SigningKey) KeyFor(kid string) (crypto.PublicKey, error) {
	for _, j := range k.published() {
		if j.Kid() == kid {
			if pub, err := j.PublicKey(); err == nil {
				return pub, nil
			}
		}
	}
	return nil, nil
}

// Sign signs payload with the current key under its algorithm (jwx's JWS
// signers; a JWS signature is the HTTP message signature's form too).
func (k *SigningKey) Sign(payload []byte) ([]byte, error) {
	return jwsbb.Sign(k.priv, k.alg.String(), payload, nil)
}

// SignJWT signs claims as a JWT of type typ with the current key, under its
// algorithm, with its kid in the header.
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
	signed, err := jwt.Sign(tok, jwt.WithKey(k.alg, k.priv, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		return "", fmt.Errorf("signing the %s: %w", typ, err)
	}
	return string(signed), nil
}
