package jwks

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
)

func keySetJSON(t *testing.T, kid string) []byte {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key, err := jwk.Import[jwk.Key](&priv.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, kid)
	set := jwk.NewSet()
	_ = set.AddKey(key)
	raw, _ := json.Marshal(set)
	return raw
}

// TestRefreshIfMissing_RateLimitedAndSingleFlight: unknown kids from
// unverified tokens cannot drive one upstream fetch each.
func TestRefreshIfMissing_RateLimitedAndSingleFlight(t *testing.T) {
	var hits atomic.Int64
	var mu sync.Mutex
	body := keySetJSON(t, "k1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(20 * time.Millisecond)
		mu.Lock()
		defer mu.Unlock()
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithOnDemandRefreshInterval(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	start := hits.Load()

	var wg sync.WaitGroup
	for i := 0; i < 20; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c.RefreshIfMissing(context.Background(), "made-up")
		}()
	}
	wg.Wait()
	if got := hits.Load() - start; got != 1 {
		t.Fatalf("20 concurrent unknown kids caused %d fetches, want 1", got)
	}
	for i := 0; i < 5; i++ {
		c.RefreshIfMissing(context.Background(), "made-up-again")
	}
	if got := hits.Load() - start; got != 1 {
		t.Fatalf("unknown kids inside the interval caused %d fetches, want 1", got)
	}

	t.Run("a rotated kid is found once the interval allows", func(t *testing.T) {
		c2, err := New(srv.URL, WithOnDemandRefreshInterval(0))
		if err != nil {
			t.Fatal(err)
		}
		defer c2.Close()
		mu.Lock()
		body = keySetJSON(t, "k2")
		mu.Unlock()
		if !c2.RefreshIfMissing(context.Background(), "k2") {
			t.Fatal("the new kid should be found and reported")
		}
		if c2.RefreshIfMissing(context.Background(), "k2") {
			t.Fatal("a known kid needs no refresh")
		}
	})
}

// TestKeySetValidator: a document the validator refuses is never parsed into
// the cache, the refusal is distinguishable from an unreachable endpoint, and
// keys cached from an earlier good fetch are dropped rather than kept serving.
func TestKeySetValidator(t *testing.T) {
	good := keySetJSON(t, "k1")
	bad := []byte(`{"keys":[{"kty":"oct","k":"c2VjcmV0"}]}`)
	var serveBad atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if serveBad.Load() {
			_, _ = w.Write(bad)
			return
		}
		_, _ = w.Write(good)
	}))
	defer srv.Close()

	refuse := errors.New("symmetric key")
	var seen atomic.Int64
	validator := WithKeySetValidator(func(raw []byte) error {
		seen.Add(1)
		if string(raw) == string(bad) {
			return refuse
		}
		return nil
	})

	c, err := New(srv.URL, validator, WithOnDemandRefreshInterval(0))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnsureLoaded(context.Background()); err != nil {
		t.Fatalf("good set: %v", err)
	}
	if !c.HasKID("k1") || seen.Load() == 0 {
		t.Fatal("the good set must be loaded, after the validator saw it")
	}

	serveBad.Store(true)
	if c.RefreshIfMissing(context.Background(), "other") {
		t.Fatal("a refused set must not report a change to retry on")
	}
	if c.HasKID("k1") || (c.KeySet() != nil && c.KeySet().Len() > 0) {
		t.Fatal("keys cached before the refusal must be dropped, not kept serving")
	}

	err = c.EnsureLoaded(context.Background())
	if !errors.Is(err, ErrKeySetRejected) || !errors.Is(err, refuse) {
		t.Fatalf("want ErrKeySetRejected wrapping the validator's error, got %v", err)
	}
}
