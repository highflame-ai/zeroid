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

// TestRefreshIfMissingErr_ReportsAnOutage: a failed fetch for an unknown kid
// is an error, inside the rate-limit interval too, and clears once a fetch
// succeeds.
func TestRefreshIfMissingErr_ReportsAnOutage(t *testing.T) {
	var down atomic.Bool
	body := keySetJSON(t, "k1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithOnDemandRefreshInterval(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	ctx := context.Background()

	down.Store(true)
	if _, err := c.RefreshIfMissingErr(ctx, "k2"); err == nil {
		t.Fatal("a failed fetch reported no error")
	}
	if _, err := c.RefreshIfMissingErr(ctx, "k3"); err == nil {
		t.Fatal("inside the interval, the failed fetch is still reported")
	}
	if _, err := c.RefreshIfMissingErr(ctx, "k1"); err != nil {
		t.Fatalf("a kid the cached set has needs no fetch: %v", err)
	}

	down.Store(false)
	c3, err := New(srv.URL, WithOnDemandRefreshInterval(0))
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	if found, err := c3.RefreshIfMissingErr(ctx, "k2"); found || err != nil {
		t.Fatalf("a key set that lacks the kid: found=%v err=%v, want false, nil", found, err)
	}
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

// TestMinFetchInterval: with WithMinFetchInterval, an unknown kid fetches
// nothing until that long after the last fetch of any kind, the first one
// included; WithOnDemandRefreshInterval alone would fetch at once.
func TestMinFetchInterval(t *testing.T) {
	var hits atomic.Int64
	body := keySetJSON(t, "k1")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = w.Write(body)
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithOnDemandRefreshInterval(0), WithMinFetchInterval(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	if err := c.EnsureLoaded(context.Background()); err != nil {
		t.Fatal(err)
	}
	start := hits.Load()
	if found, err := c.RefreshIfMissingErr(context.Background(), "k2"); found || err != nil {
		t.Fatalf("found=%v err=%v", found, err)
	}
	if got := hits.Load() - start; got != 0 {
		t.Fatalf("an unknown kid right after the first fetch caused %d fetches, want 0", got)
	}

	// Every path is held to it: retries of a failed first load return that
	// failure without fetching, and a background refresh due sooner waits.
	var down atomic.Bool
	down.Store(true)
	var hits2 atomic.Int64
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits2.Add(1)
		if down.Load() {
			http.Error(w, "down", http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write(body)
	}))
	defer srv2.Close()
	// Set directly: WithRefreshInterval ignores anything under 30 seconds.
	fastTicks := func(c *Client) { c.refreshInterval = 20 * time.Millisecond }
	c3, err := New(srv2.URL, WithMinFetchInterval(time.Hour), fastTicks)
	if err != nil {
		t.Fatal(err)
	}
	defer c3.Close()
	first := hits2.Load()
	for range 3 {
		if err := c3.EnsureLoaded(context.Background()); err == nil {
			t.Fatal("a failed load reported no error")
		}
	}
	down.Store(false)
	time.Sleep(100 * time.Millisecond) // several background ticks
	if got := hits2.Load() - first; got != 0 {
		t.Fatalf("within the floor, retries and background refreshes fetched %d times, want 0", got)
	}
	// The same ticks fetch without the floor, so the check above saw them.
	var hits3 atomic.Int64
	srv3 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits3.Add(1)
		_, _ = w.Write(body)
	}))
	defer srv3.Close()
	c4, err := New(srv3.URL, fastTicks)
	if err != nil {
		t.Fatal(err)
	}
	defer c4.Close()
	base := hits3.Load()
	time.Sleep(100 * time.Millisecond)
	if hits3.Load() == base {
		t.Fatal("background ticks fetched nothing without the floor: the test would prove nothing")
	}

	c2, err := New(srv.URL, WithOnDemandRefreshInterval(0))
	if err != nil {
		t.Fatal(err)
	}
	defer c2.Close()
	_ = c2.EnsureLoaded(context.Background())
	start = hits.Load()
	c2.RefreshIfMissing(context.Background(), "k2")
	if got := hits.Load() - start; got != 1 {
		t.Fatalf("without it, an unknown kid fetched %d times, want 1", got)
	}
}

// A call made while a fetch is in flight gets that fetch's result.
func TestMinFetchIntervalWaitsForInFlightFetch(t *testing.T) {
	k1, k2 := keySetJSON(t, "k1"), keySetJSON(t, "k2")
	var rotated atomic.Bool
	arrived, release := make(chan struct{}, 1), make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if !rotated.Load() {
			_, _ = w.Write(k1)
			return
		}
		arrived <- struct{}{}
		<-release
		_, _ = w.Write(k2)
	}))
	defer srv.Close()
	c, err := New(srv.URL, WithOnDemandRefreshInterval(0), WithMinFetchInterval(time.Hour))
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rotated.Store(true)
	c.fetchMu.Lock()
	c.lastFetchAt = time.Time{} // the floor has passed
	c.fetchMu.Unlock()
	go func() { _ = c.refresh(context.Background()) }() // a background refresh
	<-arrived
	go func() { time.Sleep(100 * time.Millisecond); close(release) }()
	if found, err := c.RefreshIfMissingErr(context.Background(), "k2"); !found || err != nil {
		t.Fatalf("found=%v err=%v: a call during the fetch did not get its result", found, err)
	}
}

// A caller that has hung up does not fail the fetch for everyone else, whose
// answer its result is until the interval passes.
func TestRefreshIfMissing_CanceledCallerStillFetches(t *testing.T) {
	k1, k2 := keySetJSON(t, "k1"), keySetJSON(t, "k2")
	var rotated atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if rotated.Load() {
			_, _ = w.Write(k2)
			return
		}
		_, _ = w.Write(k1)
	}))
	defer srv.Close()
	c, err := New(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	rotated.Store(true)
	gone, cancel := context.WithCancel(context.Background())
	cancel()
	c.RefreshIfMissing(gone, "k2")
	if !c.HasKID("k2") {
		t.Fatal("a canceled caller's refresh fetched nothing, and no other is allowed until the interval passes")
	}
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
