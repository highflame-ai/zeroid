package signing

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/mldsa"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// JWKSService holds the key new tokens are signed with and the JWKS that verifies
// them. Load the EC key first when both are used: the last key loaded signs, and
// every loaded key is published. An ML-DSA key is the exception: it signs only
// the access tokens that ask for it (SigningKeyFor), and is published apart
// (VerificationKeySet).
type JWKSService struct {
	signingKey SigningKey
	keySet     jwk.Set
	// mldsaKey is the zero value when no ML-DSA key is loaded.
	mldsaKey SigningKey
	// allKeys is keySet and the ML-DSA key.
	allKeys jwk.Set
	profile jwtalg.Profile
}

// NewJWKSService returns a service with no keys. Load at least one.
func NewJWKSService() *JWKSService {
	return &JWKSService{keySet: jwk.NewSet(), allKeys: jwk.NewSet()}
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

// SigningKey is the key a new token is signed with unless it asks for another:
// the RSA key when one is loaded, else the EC key.
func (s *JWKSService) SigningKey() SigningKey {
	return s.signingKey
}

// SigningKeyFor returns the key that signs with alg: SigningKey for its own
// algorithm or an empty alg, and the ML-DSA key, when loaded, for its own.
func (s *JWKSService) SigningKeyFor(alg string) (SigningKey, bool) {
	switch {
	case alg == "" || alg == s.signingKey.Alg.String():
		return s.signingKey, true
	case s.HasMLDSAKey() && alg == s.mldsaKey.Alg.String():
		return s.mldsaKey, true
	}
	return SigningKey{}, false
}

// UseProfile applies the server's crypto profile. Under a post-quantum-only one
// the loaded ML-DSA key, which the profile must accept, signs every token and
// is what every key set publishes: load no other key.
func (s *JWKSService) UseProfile(p jwtalg.Profile) error {
	if p.PostQuantumOnly() {
		if !s.HasMLDSAKey() || !p.Accepts(s.mldsaKey.Alg.String()) {
			return fmt.Errorf("crypto profile %q needs a signing key of %s", p, strings.Join(p.Algs(), " or "))
		}
		s.signingKey = s.mldsaKey
		s.keySet = s.allKeys
	}
	s.profile = p
	return nil
}

// Profile is the crypto profile in use.
func (s *JWKSService) Profile() jwtalg.Profile { return s.profile }

// SigningAlgs lists the algorithms SigningKeyFor accepts, the default first.
func (s *JWKSService) SigningAlgs() []string {
	algs := []string{s.signingKey.Alg.String()}
	if s.HasMLDSAKey() && !s.profile.PostQuantumOnly() {
		algs = append(algs, s.mldsaKey.Alg.String())
	}
	return algs
}

// LoadMLDSAKey loads an ML-DSA-65 or ML-DSA-87 private key (FIPS 204), a PKCS#8
// PEM that holds the seed only. Its kid is its RFC 7638 thumbprint.
func (s *JWKSService) LoadMLDSAKey(privateKeyPath string) error {
	privPEM, err := os.ReadFile(privateKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read ML-DSA private key file: %w", err)
	}
	block, _ := pem.Decode(privPEM)
	if block == nil {
		return fmt.Errorf("failed to decode PEM block from ML-DSA private key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return fmt.Errorf("failed to parse ML-DSA private key: %w", err)
	}
	priv, ok := parsed.(*mldsa.PrivateKey)
	if !ok {
		return fmt.Errorf("private key is not ML-DSA-65 or ML-DSA-87")
	}
	var alg jwa.SignatureAlgorithm
	switch params := priv.PublicKey().Parameters(); params {
	case mldsa.MLDSA65():
		alg = jwa.MLDSA65()
	case mldsa.MLDSA87():
		alg = jwa.MLDSA87()
	default:
		return fmt.Errorf("private key is %s, not ML-DSA-65 or ML-DSA-87", params)
	}
	pub, err := jwk.Import[jwk.Key](priv.PublicKey())
	if err != nil {
		return fmt.Errorf("failed to create JWK from ML-DSA key: %w", err)
	}
	keyID, err := dpop.JKT(pub)
	if err != nil {
		return fmt.Errorf("failed to compute ML-DSA key thumbprint: %w", err)
	}
	if err := addToKeySet(s.allKeys, priv.PublicKey(), keyID, alg, "sig"); err != nil {
		return fmt.Errorf("failed to add ML-DSA key to JWKS: %w", err)
	}
	s.mldsaKey = SigningKey{Alg: alg, Key: priv, KeyID: keyID}
	log.Info().Str("key_id", keyID).Stringer("alg", alg).Msg("JWKS service loaded ML-DSA key")
	return nil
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

	if err := s.publish(pubKey, keyID, jwa.ES256()); err != nil {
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

	// A warning, not an error: refusing would force a key rotation, which
	// invalidates live RS256 tokens, on anyone upgrading.
	if bits := rsaPubKey.N.BitLen(); bits < recommendedRSABits {
		log.Warn().Int("bits", bits).Int("recommended_bits", recommendedRSABits).
			Msg("RSA signing key is smaller than recommended")
	}

	if err := s.publish(rsaPubKey, keyID, jwa.RS256()); err != nil {
		return fmt.Errorf("failed to add RSA key to JWKS: %w", err)
	}

	s.signingKey = SigningKey{Alg: jwa.RS256(), Key: rsaPrivKey, KeyID: keyID}

	log.Info().Str("key_id", keyID).Msg("JWKS service loaded RSA key pair for RS256 signing")
	return nil
}

// HasRSAKeys returns true if RSA keys have been loaded.
func (s *JWKSService) HasRSAKeys() bool {
	return s.signingKey.Alg == jwa.RS256()
}

// KeySet returns the public keys every verifier can read (EC + RSA if loaded).
// It is what /.well-known/jwks.json publishes. An ML-DSA key is left out: a
// verifier that does not know its key type may refuse the whole set.
func (s *JWKSService) KeySet() jwk.Set {
	return s.keySet
}

// VerificationKeySet returns every public key an access token of this server
// may be signed with: KeySet, and the ML-DSA key if loaded.
func (s *JWKSService) VerificationKeySet() jwk.Set {
	return s.allKeys
}

// HasMLDSAKey returns true if an ML-DSA key has been loaded.
func (s *JWKSService) HasMLDSAKey() bool {
	return s.mldsaKey.Key != nil
}

// publish adds a classical key to both sets.
func (s *JWKSService) publish(pubKey crypto.PublicKey, keyID string, alg jwa.SignatureAlgorithm) error {
	if err := addToKeySet(s.keySet, pubKey, keyID, alg, "sig"); err != nil {
		return err
	}
	return addToKeySet(s.allKeys, pubKey, keyID, alg, "sig")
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
