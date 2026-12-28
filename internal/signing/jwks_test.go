package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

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
	s := NewJWKSService()
	require.NoError(t, s.LoadECKeys(ecPriv, ecPub, "ec"))
	oldToken, alg, kid := sign(t, s)
	require.Equal(t, "ES256", alg)
	require.Equal(t, "ec", kid)

	// RSA key loaded: it signs, and ES256 tokens still verify.
	require.NoError(t, s.LoadRSAKeys(rsaPriv, rsaPub, "rsa"))
	newToken, alg, kid := sign(t, s)
	require.Equal(t, "RS256", alg)
	require.Equal(t, "rsa", kid)
	require.Equal(t, 2, s.KeySet().Len())
	for _, tok := range [][]byte{oldToken, newToken} {
		_, err := jwt.Parse(tok, jwt.WithKeySet(s.KeySet()))
		require.NoError(t, err)
	}

	// retire_ec_key: the EC key is neither published nor trusted.
	retired := NewJWKSService()
	require.NoError(t, retired.LoadRSAKeys(rsaPriv, rsaPub, "rsa"))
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
	key := func(p mldsa.Parameters) string {
		k, err := mldsa.GenerateKey(p)
		require.NoError(t, err)
		der, err := x509.MarshalPKCS8PrivateKey(k)
		return writePEM(t, "mldsa.pem", "PRIVATE KEY", der, err)
	}

	s := NewJWKSService()
	require.NoError(t, s.LoadRSAKeys(rsaPriv, rsaPub, "rsa"))
	_, ok := s.SigningKeyFor("ML-DSA-65")
	require.False(t, ok)
	require.NoError(t, s.LoadMLDSAKey(key(mldsa.MLDSA65())))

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

	require.NoError(t, s.UseProfile(jwtalg.PostQuantum))
	require.ErrorContains(t, s.LoadRSAKeys(rsaPriv, rsaPub, "rsa-2"), "does not allow")
	require.Equal(t, "ML-DSA-65", s.SigningKey().Alg.String(), "a classical key cannot take over")

	require.NoError(t, NewJWKSService().LoadMLDSAKey(key(mldsa.MLDSA44())))
	require.ErrorContains(t, NewJWKSService().LoadMLDSAKey(rsaPriv), "not ML-DSA")
}
