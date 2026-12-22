package signing

import (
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

// JWKSService manages signing key pairs (ECDSA P-256 for NHI, optional RSA for SDK/human)
// and exposes a combined JWKS endpoint so verifiers can validate both token types.
type JWKSService struct {
	// ECDSA P-256 — used for agent/NHI flows (ES256). Nil only when the
	// deployer retired it (NewRSAOnlyJWKSService).
	ecPrivateKey *ecdsa.PrivateKey
	ecPublicKey  *ecdsa.PublicKey
	ecKeyID      string

	// RSA — optional, used for SDK/human flows (RS256).
	rsaPrivateKey *rsa.PrivateKey
	rsaPublicKey  *rsa.PublicKey
	rsaKeyID      string

	// signWithRSA makes SigningKey return the RSA key for every token.
	signWithRSA bool

	keySet jwk.Set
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

// SigningKey picks the key for a new token: the RSA key when the caller prefers
// it and one is loaded, or for every token after SignWithRSA; else the EC key.
func (s *JWKSService) SigningKey(preferRSA bool) SigningKey {
	if s.signWithRSA || (preferRSA && s.HasRSAKeys()) {
		return SigningKey{Alg: jwa.RS256(), Key: s.rsaPrivateKey, KeyID: s.rsaKeyID}
	}
	return SigningKey{Alg: jwa.ES256(), Key: s.ecPrivateKey, KeyID: s.ecKeyID}
}

// recommendedRSABits is the RSA modulus size CNSA 1.0 asks for.
const recommendedRSABits = 3072

// SignWithRSA makes every new token RS256. The EC key stays in the JWKS, so
// tokens it already signed keep verifying.
func (s *JWKSService) SignWithRSA() error {
	if !s.HasRSAKeys() {
		return fmt.Errorf("signing every token with RS256 requires RSA keys")
	}
	// A warning, not an error: refusing would force a key rotation, which
	// invalidates live RS256 tokens, on anyone turning this on.
	if bits := s.rsaPublicKey.N.BitLen(); bits < recommendedRSABits {
		log.Warn().Int("bits", bits).Int("recommended_bits", recommendedRSABits).
			Msg("RSA signing key is smaller than recommended")
	}
	s.signWithRSA = true
	return nil
}

// NewRSAOnlyJWKSService builds a service with no EC key: nothing is signed with
// ES256, and the JWKS neither publishes nor trusts an EC key.
func NewRSAOnlyJWKSService(privateKeyPath, publicKeyPath, keyID string) (*JWKSService, error) {
	s := &JWKSService{keySet: jwk.NewSet()}
	if err := s.LoadRSAKeys(privateKeyPath, publicKeyPath, keyID); err != nil {
		return nil, err
	}
	if err := s.SignWithRSA(); err != nil {
		return nil, err
	}
	return s, nil
}

// NewJWKSService loads the ECDSA P-256 key pair from disk and builds a JWKS.
// RSA keys are loaded separately via LoadRSAKeys (optional).
func NewJWKSService(privateKeyPath, publicKeyPath, keyID string) (*JWKSService, error) {
	privPEM, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read private key file: %w", err)
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from private key")
	}
	privKey, err := x509.ParseECPrivateKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse EC private key: %w", err)
	}

	pubPEM, err := os.ReadFile(publicKeyPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read public key file: %w", err)
	}
	block, _ = pem.Decode(pubPEM)
	if block == nil {
		return nil, fmt.Errorf("failed to decode PEM block from public key")
	}
	pubInterface, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("failed to parse public key: %w", err)
	}
	pubKey, ok := pubInterface.(*ecdsa.PublicKey)
	if !ok {
		return nil, fmt.Errorf("public key is not ECDSA")
	}

	keySet := jwk.NewSet()
	if err := addToKeySet(keySet, pubKey, keyID, jwa.ES256(), "sig"); err != nil {
		return nil, fmt.Errorf("failed to add EC key to JWKS: %w", err)
	}

	log.Info().Str("key_id", keyID).Msg("JWKS service initialized with ECDSA P-256 key pair")

	return &JWKSService{
		ecPrivateKey: privKey,
		ecPublicKey:  pubKey,
		ecKeyID:      keyID,
		keySet:       keySet,
	}, nil
}

// LoadRSAKeys loads an RSA key pair and adds the public key to the JWKS.
// This is optional — if not called, the service only supports ES256.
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

	if err := addToKeySet(s.keySet, rsaPubKey, keyID, jwa.RS256(), "sig"); err != nil {
		return fmt.Errorf("failed to add RSA key to JWKS: %w", err)
	}

	s.rsaPrivateKey = rsaPrivKey
	s.rsaPublicKey = rsaPubKey
	s.rsaKeyID = keyID

	log.Info().Str("key_id", keyID).Msg("JWKS service loaded RSA key pair for RS256 signing")
	return nil
}

// HasRSAKeys returns true if RSA keys have been loaded.
func (s *JWKSService) HasRSAKeys() bool {
	return s.rsaPrivateKey != nil
}

// KeySet returns the JWKS containing all public keys (EC + RSA if loaded).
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
