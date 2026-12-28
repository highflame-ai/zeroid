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
// is what every key set publishes: a classical key is refused from then on.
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
// keyID defaults to the JWK's kid, else the RFC 7638 thumbprint. A classical key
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
	pub, err := jwk.PublicKeyOf(key)
	if err != nil {
		return fmt.Errorf("failed to derive the public key: %w", err)
	}
	alg := algOf(priv.Public())
	if own, named := key.Algorithm(); !slices.Contains(algs, alg) || named && own.String() != alg.String() {
		return fmt.Errorf("%s: the key does not sign with %v", privateKeyPath, algs)
	}
	if publicKeyPath != "" {
		configured, err := ReadKey(publicKeyPath)
		if err == nil {
			configured, err = jwk.PublicKeyOf(configured)
		}
		if err != nil {
			return fmt.Errorf("failed to read the public key: %w", err)
		}
		if !jwk.Equal(configured, pub) {
			return fmt.Errorf("%s is not the public key of %s", publicKeyPath, privateKeyPath)
		}
	}

	if keyID == "" {
		keyID, _ = key.KeyID()
	}
	if keyID == "" {
		if keyID, err = dpop.JKT(pub); err != nil {
			return fmt.Errorf("failed to compute the key thumbprint: %w", err)
		}
	}
	// A warning, not an error: refusing would force a key rotation, which
	// invalidates live RS256 tokens, on anyone upgrading.
	if rsaPub, ok := priv.Public().(*rsa.PublicKey); ok && rsaPub.N.BitLen() < recommendedRSABits {
		log.Warn().Int("bits", rsaPub.N.BitLen()).Int("recommended_bits", recommendedRSABits).
			Msg("RSA signing key is smaller than recommended")
	}

	loaded := SigningKey{Alg: alg, Key: priv, KeyID: keyID}
	if jwtalg.IsMLDSA(alg.String()) {
		if err := addToKeySet(s.allKeys, priv.Public(), keyID, alg, "sig"); err != nil {
			return err
		}
		s.mldsaKey = loaded
	} else {
		if err := s.publish(priv.Public(), keyID, alg); err != nil {
			return err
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

// publish adds a classical key to both sets, if the profile allows one.
func (s *JWKSService) publish(pubKey crypto.PublicKey, keyID string, alg jwa.SignatureAlgorithm) error {
	if !s.profile.Accepts(alg.String()) {
		return fmt.Errorf("crypto profile %q does not allow a signing key of %s", s.profile, alg)
	}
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
