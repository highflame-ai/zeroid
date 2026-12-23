package signing

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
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

// The steps of docs/key-rotation.md. Replicas and verifiers may be one step
// apart, so each step must verify what the steps beside it sign.
func TestRSAKeyRotation(t *testing.T) {
	v1Priv, v1Pub := rsaFiles(t)
	v2Priv, v2Pub := rsaFiles(t)
	load := func(priv, pub, kid, verifyKid, verifyPath string) *JWKSService {
		s := NewJWKSService()
		require.NoError(t, s.LoadRSAKeys(priv, pub, kid))
		if verifyKid != "" {
			require.NoError(t, s.AddRSAVerifyKey(verifyKid, verifyPath))
		}
		return s
	}
	before := load(v1Priv, v1Pub, "v1", "", "")
	publish := load(v1Priv, v1Pub, "v1", "v2", v2Pub)
	swap := load(v2Priv, v2Pub, "v2", "v1", v1Pub)
	after := load(v2Priv, v2Pub, "v2", "", "")

	v1Token, _, kid := sign(t, publish)
	require.Equal(t, "v1", kid, "a verify-only key must not sign")
	v2Token, _, kid := sign(t, swap)
	require.Equal(t, "v2", kid)

	for name, tc := range map[string]struct {
		s      *JWKSService
		v1, v2 bool
	}{
		"before": {before, true, false}, "publish": {publish, true, true},
		"swap": {swap, true, true}, "after": {after, false, true},
	} {
		_, err := jwt.Parse(v1Token, jwt.WithKeySet(tc.s.KeySet()))
		require.Equal(t, tc.v1, err == nil, "%s: v1 token: %v", name, err)
		_, err = jwt.Parse(v2Token, jwt.WithKeySet(tc.s.KeySet()))
		require.Equal(t, tc.v2, err == nil, "%s: v2 token: %v", name, err)
	}

	// A private key file works too, and only its public half is published.
	s := load(v1Priv, v1Pub, "v1", "v2", v2Priv)
	doc, err := json.Marshal(s.KeySet())
	require.NoError(t, err)
	require.NotContains(t, string(doc), `"d":`)
	_, err = jwt.Parse(v2Token, jwt.WithKeySet(s.KeySet()))
	require.NoError(t, err)
}

func TestRSAKeyMistakesAreRefused(t *testing.T) {
	ecPriv, ecPub := ecFiles(t)
	v1Priv, v1Pub := rsaFiles(t)
	_, v2Pub := rsaFiles(t)

	require.ErrorContains(t, NewJWKSService().LoadRSAKeys(v1Priv, v2Pub, "v1"), "does not belong")

	s := NewJWKSService()
	require.NoError(t, s.LoadECKeys(ecPriv, ecPub, "ec"))
	require.NoError(t, s.LoadRSAKeys(v1Priv, v1Pub, "v1"))
	require.ErrorContains(t, s.AddRSAVerifyKey("v1", v2Pub), "already published")
	require.ErrorContains(t, s.LoadRSAKeys(v1Priv, v1Pub, "ec"), "already published")
	require.ErrorContains(t, s.AddRSAVerifyKey("ec", v2Pub), "already published")
	require.ErrorContains(t, s.AddRSAVerifyKey("v2", v1Pub), "already published")
	require.ErrorContains(t, s.AddRSAVerifyKey("v2", ecPub), "is not RSA")
	require.Error(t, s.AddRSAVerifyKey("v2", "missing.pem"))
	require.Equal(t, 2, s.KeySet().Len(), "a refused key must not be published")
}
