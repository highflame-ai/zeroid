package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"testing"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"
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

func sign(t *testing.T, s *JWKSService, preferRSA bool) (raw []byte, alg, kid string) {
	t.Helper()
	tok, err := jwt.NewBuilder().Subject("s").Build()
	require.NoError(t, err)
	k := s.SigningKey(preferRSA)
	raw, err = jwt.Sign(tok, k.Option("JWT"))
	require.NoError(t, err)
	return raw, k.Alg.String(), k.KeyID
}

// The three deployment states, in the order an operator moves through them.
// Tokens signed before a step must verify after it, until the EC key is retired.
func TestSigningKeyMigration(t *testing.T) {
	ecPriv, ecPub := ecFiles(t)
	rsaPriv, rsaPub := rsaFiles(t)

	// Default: unchanged from before the option existed.
	def, err := NewJWKSService(ecPriv, ecPub, "ec")
	require.NoError(t, err)
	_, alg, kid := sign(t, def, true)
	require.Equal(t, "ES256", alg, "without RSA keys everything falls back to ES256")
	require.Equal(t, "ec", kid)
	require.NoError(t, def.LoadRSAKeys(rsaPriv, rsaPub, "rsa"))
	oldToken, alg, _ := sign(t, def, false)
	require.Equal(t, "ES256", alg)
	_, alg, _ = sign(t, def, true)
	require.Equal(t, "RS256", alg)

	// sign_with_rsa: everything signs RS256, ES256 tokens still verify.
	require.NoError(t, def.SignWithRSA())
	newToken, alg, kid := sign(t, def, false)
	require.Equal(t, "RS256", alg)
	require.Equal(t, "rsa", kid)
	require.Equal(t, 2, def.KeySet().Len())
	for _, tok := range [][]byte{oldToken, newToken} {
		_, err = jwt.Parse(tok, jwt.WithKeySet(def.KeySet()))
		require.NoError(t, err)
	}

	// retire_ec_key: the EC key is neither published nor trusted.
	retired, err := NewRSAOnlyJWKSService(rsaPriv, rsaPub, "rsa")
	require.NoError(t, err)
	require.Equal(t, 1, retired.KeySet().Len())
	_, alg, _ = sign(t, retired, false)
	require.Equal(t, "RS256", alg)
	_, err = jwt.Parse(newToken, jwt.WithKeySet(retired.KeySet()))
	require.NoError(t, err)
	_, err = jwt.Parse(oldToken, jwt.WithKeySet(retired.KeySet()))
	require.Error(t, err, "a retired EC key must not verify anything")
}

func TestSignWithRSANeedsRSAKeys(t *testing.T) {
	priv, pub := ecFiles(t)
	s, err := NewJWKSService(priv, pub, "ec")
	require.NoError(t, err)
	require.Error(t, s.SignWithRSA())
}
