package signing

import (
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/internal/jwtalg"
)

func writePEM(t *testing.T, name, typ string, der []byte, err error) string {
	t.Helper()
	require.NoError(t, err)
	path := filepath.Join(t.TempDir(), name)
	require.NoError(t, os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der}), 0o600))
	return path
}

func ecFiles(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(k)
	priv = writePEM(t, "ec.pem", "EC PRIVATE KEY", der, err)
	der, err = x509.MarshalPKIXPublicKey(&k.PublicKey)
	return priv, writePEM(t, "ec.pub", "PUBLIC KEY", der, err)
}

func rsaFiles(t *testing.T) (priv, pub string) {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, 3072)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(k)
	priv = writePEM(t, "rsa.pem", "PRIVATE KEY", der, err)
	der, err = x509.MarshalPKIXPublicKey(&k.PublicKey)
	return priv, writePEM(t, "rsa.pub", "PUBLIC KEY", der, err)
}

func sign(t *testing.T, s *JWKSService) (raw []byte, alg, kid string) {
	t.Helper()
	tok, err := jwt.NewBuilder().Subject("s").Build()
	require.NoError(t, err)
	k := s.SigningKey()
	raw, err = jwt.Sign(tok, k.Option("JWT"))
	require.NoError(t, err)
	return raw, k.Alg.String(), k.KeyID
}

// The three deployment states, in the order an upgrade moves through them.
// Tokens signed before a step must verify after it, until the EC key is retired.
func TestSigningKeyMigration(t *testing.T) {
	ecPriv, ecPub := ecFiles(t)
	rsaPriv, rsaPub := rsaFiles(t)

	// No RSA key: ES256.
	s := NewJWKSService("")
	require.NoError(t, s.LoadKey(ecPriv, ecPub, "ec", jwa.ES256()))
	oldToken, alg, kid := sign(t, s)
	require.Equal(t, "ES256", alg)
	require.Equal(t, "ec", kid)

	// RSA key loaded: it signs, and ES256 tokens still verify.
	require.NoError(t, s.LoadKey(rsaPriv, rsaPub, "rsa", jwa.RS256()))
	newToken, alg, kid := sign(t, s)
	require.Equal(t, "RS256", alg)
	require.Equal(t, "rsa", kid)
	require.Equal(t, 2, s.KeySet().Len())
	for _, tok := range [][]byte{oldToken, newToken} {
		_, err := jwt.Parse(tok, jwt.WithKeySet(s.KeySet()))
		require.NoError(t, err)
	}

	// retire_ec_key: the EC key is neither published nor trusted.
	retired := NewJWKSService("")
	require.NoError(t, retired.LoadKey(rsaPriv, rsaPub, "rsa", jwa.RS256()))
	require.Equal(t, 1, retired.KeySet().Len())
	_, alg, _ = sign(t, retired)
	require.Equal(t, "RS256", alg)
	_, err := jwt.Parse(newToken, jwt.WithKeySet(retired.KeySet()))
	require.NoError(t, err)
	_, err = jwt.Parse(oldToken, jwt.WithKeySet(retired.KeySet()))
	require.Error(t, err, "a retired EC key must not verify anything")
}

// Whatever the load order, an ML-DSA key never becomes the default signer and
// is never in the standard set.
func TestMLDSAKeyIsSeparate(t *testing.T) {
	rsaPriv, rsaPub := rsaFiles(t)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(mldsaKey)
	mldsaPath := writePEM(t, "mldsa.pem", "PRIVATE KEY", der, err)

	s := NewJWKSService("")
	require.NoError(t, s.LoadKey(rsaPriv, rsaPub, "rsa", jwa.RS256()))
	_, ok := s.SigningKeyFor("ML-DSA-65")
	require.False(t, ok)
	require.NoError(t, s.LoadKey(mldsaPath, "", "", jwa.MLDSA65()))

	require.Equal(t, "RS256", s.SigningKey().Alg.String())
	require.Equal(t, 1, s.KeySet().Len())
	require.Equal(t, 2, s.VerificationKeySet().Len())
	k, ok := s.SigningKeyFor("ML-DSA-65")
	require.True(t, ok)
	tok, err := jwt.NewBuilder().Subject("s").Build()
	require.NoError(t, err)
	raw, err := jwt.Sign(tok, k.Option("JWT"))
	require.NoError(t, err)
	_, err = jwt.Parse(raw, jwt.WithKeySet(s.VerificationKeySet()))
	require.NoError(t, err)
	_, err = jwt.Parse(raw, jwt.WithKeySet(s.KeySet()))
	require.Error(t, err)

	// Under a post-quantum-only profile it is the only signer, and is in both.
	s = NewJWKSService(jwtalg.PostQuantum)
	require.ErrorContains(t, s.LoadKey(rsaPriv, rsaPub, "rsa", jwa.RS256()), "does not allow")
	require.NoError(t, s.LoadKey(mldsaPath, "", "", jwa.MLDSA65()))
	require.ErrorContains(t, s.LoadKey(rsaPriv, rsaPub, "rsa", jwa.RS256()), "does not allow")
	require.Equal(t, "ML-DSA-65", s.SigningKey().Alg.String(), "a classical key cannot take over")
	require.Equal(t, 1, s.KeySet().Len())
	require.Equal(t, 1, s.VerificationKeySet().Len())
}

// One loader reads every key type, from each file format deployments have, and
// signs with the only algorithm the setting and the key share.
func TestLoadKeyFormats(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mldsa44, err := mldsa.GenerateKey(mldsa.MLDSA44())
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA87())
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	pkcs8 := func(k any) string {
		der, err := x509.MarshalPKCS8PrivateKey(k)
		return writePEM(t, "k.pem", "PRIVATE KEY", der, err)
	}
	jwkFile := func(raw any, members map[string]any) string {
		k, err := jwk.Import[jwk.Key](raw)
		require.NoError(t, err)
		for name, v := range members {
			require.NoError(t, k.Set(name, v))
		}
		b, err := json.Marshal(k)
		require.NoError(t, err)
		path := filepath.Join(t.TempDir(), "k.jwk")
		require.NoError(t, os.WriteFile(path, b, 0o600))
		return path
	}
	sec1, err := x509.MarshalECPrivateKey(ecKey)
	require.NoError(t, err)
	mldsaAlgs := []jwa.SignatureAlgorithm{jwa.MLDSA44(), jwa.MLDSA65(), jwa.MLDSA87()}
	es256, rs256 := []jwa.SignatureAlgorithm{jwa.ES256()}, []jwa.SignatureAlgorithm{jwa.RS256()}

	for name, tc := range map[string]struct {
		path string
		algs []jwa.SignatureAlgorithm
		want string
	}{
		"EC SEC 1":     {writePEM(t, "k.pem", "EC PRIVATE KEY", sec1, nil), es256, "ES256"},
		"EC PKCS#8":    {pkcs8(ecKey), es256, "ES256"},
		"EC JWK":       {jwkFile(ecKey, nil), es256, "ES256"},
		"RSA PKCS#1":   {writePEM(t, "k.pem", "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rsaKey), nil), rs256, "RS256"},
		"RSA PKCS#8":   {pkcs8(rsaKey), rs256, "RS256"},
		"RSA JWK":      {jwkFile(rsaKey, map[string]any{"alg": "RS256"}), rs256, "RS256"},
		"ML-DSA PKCS8": {pkcs8(mldsaKey), mldsaAlgs, "ML-DSA-87"},
		"ML-DSA-44":    {pkcs8(mldsa44), mldsaAlgs, "ML-DSA-44"},
		"ML-DSA JWK":   {jwkFile(mldsaKey, nil), mldsaAlgs, "ML-DSA-87"},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewJWKSService("")
			require.NoError(t, s.LoadKey(tc.path, "", "", tc.algs...))
			k, ok := s.SigningKeyFor(tc.want)
			require.True(t, ok)
			require.Equal(t, tc.want, k.Alg.String())
			require.NotEmpty(t, k.KeyID)
			for _, key := range s.VerificationKeySet().All() {
				private, err := jwk.IsPrivateKey(key)
				require.NoError(t, err)
				require.False(t, private, "only the public half is published")
			}
		})
	}

	for name, tc := range map[string]struct {
		path string
		algs []jwa.SignatureAlgorithm
	}{
		"RSA key in the ML-DSA setting": {pkcs8(rsaKey), mldsaAlgs},
		"ML-DSA key in the EC setting":  {pkcs8(mldsaKey), es256},
		"RSA key in the EC setting":     {pkcs8(rsaKey), es256},
		"P-384 key":                     {pkcs8(p384), es256},
		"Ed25519 key":                   {pkcs8(edKey), es256},
		"JWK naming another alg":        {jwkFile(rsaKey, map[string]any{"alg": "PS256"}), rs256},
		"public JWK":                    {jwkFile(&ecKey.PublicKey, nil), es256},
		"symmetric JWK":                 {jwkFile([]byte("0123456789abcdef0123456789abcdef"), nil), es256},
	} {
		t.Run(name, func(t *testing.T) {
			s := NewJWKSService("")
			require.Error(t, s.LoadKey(tc.path, "", "", tc.algs...))
			require.Zero(t, s.VerificationKeySet().Len())
		})
	}

	// A JWK's own key ID wins over the configured one, which a PEM uses. A JWK
	// file may serve as both files, and another key's public file is refused.
	withKid := jwkFile(ecKey, map[string]any{"kid": "own"})
	s := NewJWKSService("")
	require.NoError(t, s.LoadKey(withKid, withKid, "set", es256...))
	require.Equal(t, "own", s.SigningKey().KeyID)
	require.ErrorContains(t, s.LoadKey(pkcs8(rsaKey), "", "own", rs256...), "already has the key ID")
	require.Equal(t, "ES256", s.SigningKey().Alg.String(), "a refused key does not sign")
	require.NoError(t, s.LoadKey(pkcs8(rsaKey), "", "set", rs256...))
	require.Equal(t, "set", s.SigningKey().KeyID)
	_, otherPub := ecFiles(t)
	require.ErrorContains(t, NewJWKSService("").LoadKey(withKid, otherPub, "", es256...), "is not the public key of")
}
