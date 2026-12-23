package signing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"
)

// JWKSService holds the key new tokens are signed with and the JWKS that verifies
// them. Load the EC key first when both are used: the last key pair loaded signs.
// Every loaded key is published, and so are the verify-only ones.
type JWKSService struct {
	signingKey SigningKey
	keySet     jwk.Set
}

// NewJWKSService returns a service with no keys. Load at least one.
func NewJWKSService() *JWKSService {
	return &JWKSService{keySet: jwk.NewSet()}
}

// SigningKey is an issuer key with the alg and kid its tokens carry.
type SigningKey struct {
	Alg   jwa.SignatureAlgorithm
	Key   crypto.Signer
	KeyID string
}

// Option returns the jwt.Sign option for this key. kid lets verifiers pick the
// right key from the JWKS; jwx doesn't default typ, so it is always set.
func (k SigningKey) Option(typ string) jwt.SignOption {
	hdrs := jws.NewHeaders()
	_ = hdrs.Set(jws.KeyIDKey, k.KeyID)
	_ = hdrs.Set(jws.TypeKey, typ)
	return jwt.WithKey(k.Alg, k.Key, jws.WithProtectedHeaders(hdrs))
}

// SigningKey is the key every new token is signed with: the RSA key when one is
// loaded, else the EC key.
func (s *JWKSService) SigningKey() SigningKey {
	return s.signingKey
}

// recommendedRSABits is the RSA modulus size CNSA 1.0 asks for.
const recommendedRSABits = 3072

// LoadECKeys loads an ECDSA P-256 key pair and adds the public key to the JWKS.
func (s *JWKSService) LoadECKeys(privateKeyPath, publicKeyPath, keyID string) error {
	privPEM, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read private key file: %w", err)
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block from private key")
	}
	privKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse EC private key: %w", err)
	}

	pubPEM, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read public key file: %w", err)
	}
	block, _ = pem.Decode(pubPEM)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block from public key")
	}
	pubInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse public key: %w", err)
	}
	pubKey, ok := pubInterface.(*ecdsa.PublicKey)
	if !ok {
		return fmt.Errorf("public key is not ECDSA")
	}

	if err := addToKeySet(s.keySet, pubKey, keyID, jwa.ES256(), "sig"); err != nil {
		return fmt.Errorf("failed to add EC key to JWKS: %w", err)
	}

	log.Info().Str("key_id", keyID).Msg("JWKS service loaded ECDSA P-256 key pair")

	s.signingKey = SigningKey{Alg: jwa.ES256(), Key: privKey, KeyID: keyID}
	return nil
}

// LoadRSAKeys loads an RSA key pair and adds the public key to the JWKS.
// From then on the RSA key signs every new token.
func (s *JWKSService) LoadRSAKeys(privateKeyPath, publicKeyPath, keyID string) error {
	privPEM, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read RSA private key file: %w", err)
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block from RSA private key")
	}
	privKey, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		// Fallback to PKCS1 format.
		privKeyPKCS1, err2 := x509.ParsePKCS1PrivateKey(block.Bytes)
		if err2 != nil {
			return fmt.Errorf("failed to parse RSA private key (tried PKCS8 and PKCS1): %w", err)
		}
		privKey = privKeyPKCS1
	}
	rsaPrivKey, ok := privKey.(*rsa.PrivateKey)
	if !ok {
		return fmt.Errorf("private key is not RSA")
	}

	pubPEM, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read RSA public key file: %w", err)
	}
	block, _ = pem.Decode(pubPEM)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block from RSA public key")
	}
	pubInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse RSA public key: %w", err)
	}
	rsaPubKey, ok := pubInterface.(*rsa.PublicKey)
	if !ok {
		return fmt.Errorf("public key is not RSA")
	}

	// A rotation that swaps only one of the two files would issue tokens that
	// nothing can verify.
	if !rsaPrivKey.PublicKey.Equal(rsaPubKey) {
		return fmt.Errorf("RSA public key %s does not belong to private key %s", publicKeyPath, privateKeyPath)
	}

	// A warning, not an error: refusing would force a key rotation, which
	// invalidates live RS256 tokens, on anyone upgrading.
	if bits := rsaPubKey.N.BitLen(); bits < recommendedRSABits {
		log.Warn().Int("bits", bits).Int("recommended_bits", recommendedRSABits).
			Msg("RSA signing key is smaller than recommended")
	}

	if err := addToKeySet(s.keySet, rsaPubKey, keyID, jwa.RS256(), "sig"); err != nil {
		return fmt.Errorf("failed to add RSA key to JWKS: %w", err)
	}

	s.signingKey = SigningKey{Alg: jwa.RS256(), Key: rsaPrivKey, KeyID: keyID}

	log.Info().Str("key_id", keyID).Msg("JWKS service loaded RSA key pair for RS256 signing")
	return nil
}

// AddRSAVerifyKey publishes and trusts an RSA key that signs nothing: the next
// signing key before it takes over, or an earlier one until its tokens expire.
// path is a PEM or JWK file; only the public half is kept. keyID must be the kid
// the key signs or signed with.
func (s *JWKSService) AddRSAVerifyKey(keyID, path string) error {
	raw, err := os.ReadFile(path)
	if err != nil {
		return fmt.Errorf("failed to read RSA verify-only key %q: %w", keyID, err)
	}
	key, err := jwk.ParseKey(raw, jwk.WithX509(!bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))))
	if err != nil {
		return fmt.Errorf("failed to parse RSA verify-only key %q: %w", keyID, err)
	}
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		return fmt.Errorf("RSA verify-only key %q: %w", keyID, err)
	}
	rsaPub, err := jwk.Export[*rsa.PublicKey](pub)
	if err != nil {
		return fmt.Errorf("verify-only key %q is not RSA: %w", keyID, err)
	}

	for i := range s.keySet.Len() {
		have, _ := s.keySet.Key(i)
		if kid, _ := have.KeyID(); kid == keyID {
			return fmt.Errorf("RSA verify-only key %q repeats a published key ID", keyID)
		}
		if havePub, err := jwk.Export[*rsa.PublicKey](have); err == nil && havePub.Equal(rsaPub) {
			return fmt.Errorf("RSA verify-only key %q is already published under another key ID", keyID)
		}
	}

	if err := addToKeySet(s.keySet, rsaPub, keyID, jwa.RS256(), "sig"); err != nil {
		return fmt.Errorf("failed to add RSA verify-only key %q to JWKS: %w", keyID, err)
	}

	log.Info().Str("key_id", keyID).Msg("JWKS service loaded verify-only RSA key")
	return nil
}

// HasRSAKeys returns true if an RSA key signs.
func (s *JWKSService) HasRSAKeys() bool {
	return s.signingKey.Alg == jwa.RS256()
}

// KeySet returns the JWKS containing every published public key.
func (s *JWKSService) KeySet() jwk.Set {
	return s.keySet
}

// addToKeySet creates a JWK from a public key and adds it to the set. The
// use parameter is set verbatim. All current callers pass "sig" because
// lestrrat-go/jwx's keySetProvider.selectKey (jws/key_provider.go:115-121
// in v4) hardcodes a check that rejects keys whose use is anything other
// than "" or "sig". The SPIFFE JWT-SVID §6 value "JWT-SVID" remains
// unreachable until either jwx relaxes the check upstream or we switch
// our verifier off WithKeySet to manual per-kid key lookup. Tracked as
// the jwx-compatibility blocker on issue #43.
func addToKeySet(set jwk.Set, pubKey crypto.PublicKey, keyID string, alg jwa.SignatureAlgorithm, use string) error {
	// jwx v4: Import[T Key] replaces the v2 FromRaw constructor. Using the
	// Key interface as T yields a generic jwk.Key whose concrete type is
	// chosen by the import dispatcher based on the raw key's Go type.
	jwkKey, err := jwk.Import[jwk.Key](pubKey)
	if err != nil {
		return fmt.Errorf("failed to create JWK from public key: %w", err)
	}
	if err := jwkKey.Set(jwk.KeyIDKey, keyID); err != nil {
		return fmt.Errorf("failed to set key ID: %w", err)
	}
	if err := jwkKey.Set(jwk.AlgorithmKey, alg); err != nil {
		return fmt.Errorf("failed to set algorithm: %w", err)
	}
	// In-memory keys keep use=sig because lestrrat-go/jwx's verifier skips
	// any key whose use is set to anything other than "sig". The standard
	// /.well-known/jwks.json publishes them unchanged (RFC 7517 §4.2, the
	// value stock OIDC / JWT libraries accept); the separate
	// /.well-known/spiffe-trust-bundle.json handler rewrites use to
	// "JWT-SVID" so SPIFFE-strict consumers see the value JWT-SVID §4 requires.
	if err := jwkKey.Set(jwk.KeyUsageKey, use); err != nil {
		return fmt.Errorf("failed to set key usage: %w", err)
	}
	if err := set.AddKey(jwkKey); err != nil {
		return fmt.Errorf("failed to add key to set: %w", err)
	}
	return nil
}
