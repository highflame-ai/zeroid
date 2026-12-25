package service

import (
	"bytes"
	"compress/zlib"
	"context"
	"encoding/base64"
	"fmt"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/signing"
)

// DefaultStatusListTTL is how long a published list stays valid when the
// deployment does not choose. It is also the worst case delay before a verifier
// that caches the list sees a revocation, so it trades propagation against how
// often the list is rebuilt.
const DefaultStatusListTTL = 5 * time.Minute

// statusListBits is the width of one entry in the bit array. One bit
// (VALID/INVALID) is everything a verifier can act on here: expiry is carried
// by the token's own exp, and a suspended identity's credentials are revoked
// (#474), so there is no third state to publish.
const statusListBits = 1

// DefaultStatusListReserve is how many positions past the highest index handed
// out a published list covers. A verifier caches the list for its whole life,
// so a token minted after it fetched one must still have a position inside the
// array that verifier holds; without headroom that token would look INVALID
// (its index past the end) until the verifier refetched. 10000 positions is
// 1.25 KB of bit array before compression, and a deployment issuing faster than
// that inside one list lifetime should raise status_list.reserve_entries.
const DefaultStatusListReserve = 10000

// StatusListStore is what building the list needs: the highest bit position
// handed out, and the positions whose credential is revoked. The postgres
// credential repository implements it.
type StatusListStore interface {
	StatusListBits(ctx context.Context) (size int64, revoked []int64, err error)
}

// StatusListService publishes the deployment's OAuth Token Status List
// (draft-ietf-oauth-status-list): a signed JWT carrying a compressed bit array
// that a resource server polls instead of calling introspection on every
// request. One list covers the deployment, and a credential's bit is set from
// its row's is_revoked, so every revocation path reaches the list without a
// second write.
type StatusListService struct {
	store   StatusListStore
	jwksSvc *signing.JWKSService
	issuer  string
	uri     string
	ttl     time.Duration
	reserve int
	now     func() time.Time

	mu        sync.Mutex
	cached    string
	expiresAt time.Time
}

// NewStatusListService builds the service. uri is the absolute URL the list is
// published at, which is also the value a token's status_list claim names, so
// it must be the address a verifier can reach rather than the one the server
// listens on.
func NewStatusListService(store StatusListStore, jwksSvc *signing.JWKSService, issuer, uri string, ttl time.Duration, reserve int) *StatusListService {
	if ttl <= 0 {
		ttl = DefaultStatusListTTL
	}

	if reserve < 0 {
		reserve = 0
	}

	return &StatusListService{
		store:   store,
		jwksSvc: jwksSvc,
		issuer:  issuer,
		uri:     uri,
		ttl:     ttl,
		reserve: reserve,
		now:     time.Now,
	}
}

// URI is the URL the list is published at, and the value a token's status_list
// claim names.
func (s *StatusListService) URI() string { return s.uri }

// Token returns the signed list and the instant it stops being valid. The
// result is cached until shortly before then: building it reads the revoked
// rows, and a verifier is told to cache it for its lifetime anyway.
func (s *StatusListService) Token(ctx context.Context) (string, time.Time, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := s.now()
	// Refresh a little early so a verifier that fetches just before expiry
	// still gets a list with meaningful life left in it.
	if s.cached != "" && now.Before(s.expiresAt.Add(-s.ttl/10)) {
		return s.cached, s.expiresAt, nil
	}

	size, revoked, err := s.store.StatusListBits(ctx)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to read the status list state: %w", err)
	}

	// Positions past the highest index handed out are published too, so a token
	// issued while a verifier is holding this list still has a readable entry.
	bits, err := packStatusBits(size+int64(s.reserve), revoked)
	if err != nil {
		return "", time.Time{}, err
	}

	lst, err := compressStatusBits(bits)
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to compress the status list: %w", err)
	}

	expiresAt := now.Add(s.ttl)
	tok := jwt.New()
	_ = tok.Set("iss", s.issuer)
	// sub is the list's own URL, and a verifier MUST reject a list whose sub
	// is not the URL it fetched (§4.1), so this cannot drift from the claim.
	_ = tok.Set("sub", s.uri)
	_ = tok.Set("iat", now)
	_ = tok.Set("exp", expiresAt)
	_ = tok.Set(domain.ClaimStatusList, map[string]any{
		"bits": statusListBits,
		"lst":  lst,
	})

	signed, err := jwt.Sign(tok, s.jwksSvc.SigningKey().Option(domain.JWTTypStatusList))
	if err != nil {
		return "", time.Time{}, fmt.Errorf("failed to sign the status list: %w", err)
	}

	s.cached, s.expiresAt = string(signed), expiresAt

	return s.cached, s.expiresAt, nil
}

// packStatusBits returns the §4.1 bit array: entry i is bit i%8 of byte i/8,
// least significant bit first. Positions past the last entry are invalid by
// construction, so an out-of-range index is a bug rather than something to
// ignore: a bit written past the end would silently not exist.
func packStatusBits(size int64, revoked []int64) ([]byte, error) {
	if size < 0 {
		return nil, fmt.Errorf("status list size %d is negative", size)
	}

	out := make([]byte, (size+7)/8)
	for _, idx := range revoked {
		if idx < 0 || idx >= size {
			return nil, fmt.Errorf("revoked status list index %d is outside the list's %d entries", idx, size)
		}

		out[idx/8] |= 1 << (idx % 8)
	}

	return out, nil
}

// compressStatusBits is the §4.1 lst: the bit array compressed with DEFLATE in
// the ZLIB format, then base64url-encoded without padding.
func compressStatusBits(bits []byte) (string, error) {
	var buf bytes.Buffer

	zw := zlib.NewWriter(&buf)
	if _, err := zw.Write(bits); err != nil {
		return "", err
	}

	if err := zw.Close(); err != nil {
		return "", err
	}

	return base64.RawURLEncoding.EncodeToString(buf.Bytes()), nil
}
