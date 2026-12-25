package service

import (
	"bytes"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/signing"
)

type fakeStatusListStore struct {
	size    int64
	revoked []int64
	err     error
	calls   int
}

func (f *fakeStatusListStore) StatusListBits(context.Context) (int64, []int64, error) {
	f.calls++

	return f.size, f.revoked, f.err
}

func statusListTestService(t *testing.T, store StatusListStore) (*StatusListService, *signing.JWKSService) {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	dir := t.TempDir()

	privDER, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)

	privPath := filepath.Join(dir, "ec.pem")
	require.NoError(t, os.WriteFile(privPath, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: privDER}), 0o600))

	pubDER, err := x509.MarshalPKIXPublicKey(&key.PublicKey)
	require.NoError(t, err)

	pubPath := filepath.Join(dir, "ec.pub")
	require.NoError(t, os.WriteFile(pubPath, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: pubDER}), 0o600))

	jwksSvc := signing.NewJWKSService()
	require.NoError(t, jwksSvc.LoadECKeys(privPath, pubPath, "test-key"))

	svc := NewStatusListService(store, jwksSvc, "https://id.example.com", "https://id.example.com/oauth2/status-list", 5*time.Minute, DefaultStatusListReserve)

	return svc, jwksSvc
}

// The §4.1 bit array: entry i is bit i%8 of byte i/8, least significant bit
// first, and an index past the end is a bug rather than something to drop.
func TestPackStatusBits(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		size    int64
		revoked []int64
		want    []byte
		wantErr bool
	}{
		{name: "empty list", size: 0, want: []byte{}},
		{name: "first entry", size: 1, revoked: []int64{0}, want: []byte{0x01}},
		{name: "last bit of the first byte", size: 8, revoked: []int64{7}, want: []byte{0x80}},
		{name: "second byte", size: 9, revoked: []int64{8}, want: []byte{0x00, 0x01}},
		{name: "two entries in one byte", size: 16, revoked: []int64{1, 2}, want: []byte{0x06, 0x00}},
		{name: "no revoked entries", size: 12, want: []byte{0x00, 0x00}},
		{name: "index past the end", size: 4, revoked: []int64{4}, wantErr: true},
		{name: "negative index", size: 4, revoked: []int64{-1}, wantErr: true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			got, err := packStatusBits(tc.size, tc.revoked)
			if tc.wantErr {
				require.Error(t, err)

				return
			}

			require.NoError(t, err)
			require.Equal(t, tc.want, got)
		})
	}
}

func TestStatusListToken(t *testing.T) {
	t.Parallel()

	store := &fakeStatusListStore{size: 10, revoked: []int64{3}}
	svc, jwksSvc := statusListTestService(t, store)

	raw, expiresAt, err := svc.Token(context.Background())
	require.NoError(t, err)
	require.WithinDuration(t, time.Now().Add(5*time.Minute), expiresAt, time.Minute)

	// The JOSE header is what tells a verifier this is a status list rather
	// than an access token.
	parts := bytes.Split([]byte(raw), []byte("."))
	require.Len(t, parts, 3)

	headerJSON, err := base64.RawURLEncoding.DecodeString(string(parts[0]))
	require.NoError(t, err)

	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	require.NoError(t, json.Unmarshal(headerJSON, &header))
	require.Equal(t, domain.JWTTypStatusList, header.Typ)
	require.Equal(t, "test-key", header.Kid)
	require.Equal(t, "ES256", header.Alg)

	// Signed by the issuer key, and the sub is the URL a verifier fetched.
	parsed, err := jwt.Parse([]byte(raw), jwt.WithKeySet(jwksSvc.KeySet()), jwt.WithValidate(false))
	require.NoError(t, err)

	sub, ok := parsed.Subject()
	require.True(t, ok)
	require.Equal(t, svc.URI(), sub)

	iss, ok := parsed.Issuer()
	require.True(t, ok)
	require.Equal(t, "https://id.example.com", iss)

	var claim struct {
		Bits int    `json:"bits"`
		Lst  string `json:"lst"`
	}

	statusList, ok := parsed.Field(domain.ClaimStatusList)
	require.True(t, ok)

	claimJSON, err := json.Marshal(statusList)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(claimJSON, &claim))
	require.Equal(t, statusListBits, claim.Bits)

	// The bit for entry 3 is set, and nothing else.
	lst, err := base64.RawURLEncoding.DecodeString(claim.Lst)
	require.NoError(t, err)

	zr, err := zlib.NewReader(bytes.NewReader(lst))
	require.NoError(t, err)

	bits, err := io.ReadAll(zr)
	require.NoError(t, err)
	require.NoError(t, zr.Close())

	// Entry 3 is set; the array also covers the reserved headroom past the last
	// issued position, and every one of those entries reads VALID.
	require.Len(t, bits, (10+DefaultStatusListReserve+7)/8)
	require.Equal(t, byte(0x08), bits[0])
	require.Zero(t, bits[1])

	for _, b := range bits[1:] {
		require.Zero(t, b)
	}
}

// A verifier caches the list for its lifetime, so it must not be rebuilt on
// every request, and it must be rebuilt once it has expired.
func TestStatusListTokenIsCached(t *testing.T) {
	t.Parallel()

	store := &fakeStatusListStore{size: 8}
	svc, _ := statusListTestService(t, store)

	now := time.Now()
	svc.now = func() time.Time { return now }

	first, _, err := svc.Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, 1, store.calls)

	second, _, err := svc.Token(context.Background())
	require.NoError(t, err)
	require.Equal(t, first, second)
	require.Equal(t, 1, store.calls)

	// A revocation lands: the next build must see it.
	store.revoked = []int64{0}
	now = now.Add(6 * time.Minute)

	third, _, err := svc.Token(context.Background())
	require.NoError(t, err)
	require.NotEqual(t, first, third)
	require.Equal(t, 2, store.calls)
}

// A verifier holds a list for its whole life, so a token minted after it fetched
// one must still find a position inside the array. The headroom is what makes
// that true: without it the new token's index is past the end, which the draft
// reads as INVALID.
func TestStatusListCoversPositionsNotYetIssued(t *testing.T) {
	t.Parallel()

	svc, _ := statusListTestService(t, &fakeStatusListStore{size: 3})

	raw, _, err := svc.Token(context.Background())
	require.NoError(t, err)

	parsed, err := jwt.Parse([]byte(raw), jwt.WithVerify(false))
	require.NoError(t, err)

	claim, ok := parsed.Field(domain.ClaimStatusList)
	require.True(t, ok)

	var fields struct {
		Lst string `json:"lst"`
	}

	claimJSON, err := json.Marshal(claim)
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(claimJSON, &fields))

	lst, err := base64.RawURLEncoding.DecodeString(fields.Lst)
	require.NoError(t, err)

	zr, err := zlib.NewReader(bytes.NewReader(lst))
	require.NoError(t, err)

	bits, err := io.ReadAll(zr)
	require.NoError(t, err)
	require.NoError(t, zr.Close())

	// Every position the deployment could hand out before this list expires is
	// inside the array, and reads VALID.
	require.GreaterOrEqual(t, len(bits)*8, 3+DefaultStatusListReserve)
	require.Zero(t, bits[3/8]&(1<<(3%8)))
}

func TestStatusListTokenEmptyDeployment(t *testing.T) {
	t.Parallel()

	svc, _ := statusListTestService(t, &fakeStatusListStore{})

	raw, _, err := svc.Token(context.Background())
	require.NoError(t, err)
	require.NotEmpty(t, raw)
}

// additional_claims must not be able to point a verifier at a list the
// deployment does not publish, or at a position whose bit says VALID.
func TestStatusListClaimIsReserved(t *testing.T) {
	t.Parallel()

	require.True(t, reservedClaims[domain.ClaimStatusList],
		"status_list must stay in reservedClaims: issuance is the only writer, and additional_claims runs after it")
}
