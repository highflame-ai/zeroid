package signing

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rsa"
	"fmt"
	"os"
	"slices"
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

// NewJWKSService returns a service with no keys. Load at least one. Under a
// post-quantum-only profile its ML-DSA key signs every token and is what every
// key set publishes, and a classical key is refused.
func NewJWKSService(p jwtalg.Profile) *JWKSService {
	return &JWKSService{keySet: jwk.NewSet(), allKeys: jwk.NewSet(), profile: p}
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

// recommendedRSABits is the RSA modulus size CNSA 1.0 asks for.
const recommendedRSABits = 3072

// ReadKey parses the key in path, a JWK or PEM (jwx's parser for both).
func ReadKey(path string) (jwk.Key, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return jwk.ParseKey(raw, jwk.WithX509(!bytes.HasPrefix(bytes.TrimSpace(raw), []byte("{"))))
}

// LoadKey loads a private key, a JWK or PEM, that signs with one of algs, and
// publishes its public half. publicKeyPath, when set, must hold the same key.
// A JWK's own kid is the key ID, else keyID, else the RFC 7638 thumbprint: a file
// that names its key must not sign under the ID of the key it replaced. No two
// keys may share an ID, since verifiers find a key by it. A classical key
// signs every new token from then on; for an ML-DSA key see SigningKeyFor.
func (s *JWKSService) LoadKey(privateKeyPath, publicKeyPath, keyID string, algs ...jwa.SignatureAlgorithm) error {
	key, err := ReadKey(privateKeyPath)
	if err != nil {
		return fmt.Errorf("failed to read the private key: %w", err)
	}
	priv, err := jwk.Export[crypto.Signer](key)
	if err != nil {
		return fmt.Errorf("%s holds no private signing key: %w", privateKeyPath, err)
	}
	alg := algOf(priv.Public())
	if own, named := key.Algorithm(); !slices.Contains(algs, alg) || named && own.String() != alg.String() {
		return fmt.Errorf("%s: the key does not sign with %v", privateKeyPath, algs)
	}
	if !s.profile.Accepts(alg.String()) {
		return fmt.Errorf("crypto profile %q does not allow a signing key of %s: use %s", s.profile, alg, strings.Join(s.profile.Algs(), " or "))
	}
	if publicKeyPath != "" {
		configured, err := ReadKey(publicKeyPath)
		if err != nil {
			return fmt.Errorf("failed to read the public key: %w", err)
		}
		if !jwk.Equal(configured, key) {
			return fmt.Errorf("%s is not the public key of %s", publicKeyPath, privateKeyPath)
		}
	}

	if own, _ := key.KeyID(); own != "" {
		keyID = own
	}
	if keyID == "" {
		if keyID, err = dpop.JKT(key); err != nil {
			return fmt.Errorf("failed to compute the key thumbprint: %w", err)
		}
	}
	// A warning, not an error: refusing would force a key rotation, which
	// invalidates live RS256 tokens, on anyone upgrading.
	if rsaPub, ok := priv.Public().(*rsa.PublicKey); ok && rsaPub.N.BitLen() < recommendedRSABits {
		log.Warn().Int("bits", rsaPub.N.BitLen()).Int("recommended_bits", recommendedRSABits).
			Msg("RSA signing key is smaller than recommended")
	}

	if _, taken := s.allKeys.LookupKeyID(keyID); taken {
		return fmt.Errorf("%s: another signing key already has the key ID %q", privateKeyPath, keyID)
	}
	pub, err := publicJWK(priv.Public(), keyID, alg)
	if err != nil {
		return err
	}
	if err := s.allKeys.AddKey(pub); err != nil {
		return fmt.Errorf("failed to add key to set: %w", err)
	}
	loaded, isMLDSA := SigningKey{Alg: alg, Key: priv, KeyID: keyID}, jwtalg.IsMLDSA(alg.String())
	if isMLDSA {
		s.mldsaKey = loaded
	}
	if !isMLDSA || s.profile.PostQuantumOnly() {
		if err := s.keySet.AddKey(pub); err != nil {
			return fmt.Errorf("failed to add key to set: %w", err)
		}
		s.signingKey = loaded
	}
	log.Info().Str("key_id", keyID).Stringer("alg", alg).Msg("JWKS service loaded signing key")
	return nil
}

// algOf is the one algorithm this server signs with by a key of pub's type, the
// zero value if none. It is stated here because jwx signs ES256 with any curve.
func algOf(pub crypto.PublicKey) jwa.SignatureAlgorithm {
	switch k := pub.(type) {
	case *rsa.PublicKey:
		return jwa.RS256()
	case *mldsa.PublicKey:
		return jwtalg.MLDSA[k.Parameters()]
	case *ecdsa.PublicKey:
		if k.Curve == elliptic.P256() {
			return jwa.ES256()
		}
	}
	return jwa.SignatureAlgorithm{}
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

// publicJWK is pub as the key sets publish it.
//
// use is "sig" because jwx's key set verifier skips a key whose use is anything
// else. /.well-known/jwks.json publishes it unchanged (RFC 7517 §4.2);
// /.well-known/spiffe-trust-bundle.json rewrites it to "JWT-SVID", which
// JWT-SVID §4 requires.
func publicJWK(pub crypto.PublicKey, keyID string, alg jwa.SignatureAlgorithm) (jwk.Key, error) {
	key, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		return nil, fmt.Errorf("failed to create JWK from public key: %w", err)
	}
	for name, value := range map[string]any{jwk.KeyIDKey: keyID, jwk.AlgorithmKey: alg, jwk.KeyUsageKey: "sig"} {
		if err := key.Set(name, value); err != nil {
			return nil, fmt.Errorf("failed to set %s: %w", name, err)
		}
	}
	return key, nil
}
