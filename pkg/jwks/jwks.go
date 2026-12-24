package jwks

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/rs/zerolog"
)

// maxBodyBytes caps the JWKS response body to prevent a malicious or
// compromised issuer from exhausting memory during a fetch. JWKS documents
// are typically a few KB; 1 MiB is generous headroom.
const maxBodyBytes = 1 << 20 // 1 MiB

const (
	defaultRefreshInterval = 5 * time.Minute
	defaultRequestTimeout  = 10 * time.Second
	minRefreshInterval     = 30 * time.Second
	// defaultOnDemandInterval spaces RefreshIfMissing fetches, so tokens
	// naming made-up kids cannot drive one upstream fetch each.
	defaultOnDemandInterval = 10 * time.Second
)

// Client fetches and caches a JWKS from a remote endpoint.
// It supports periodic background refresh and on-demand refresh when
// a token presents an unknown kid.
type Client struct {
	url             string
	refreshInterval time.Duration
	requestTimeout  time.Duration
	httpClient      *http.Client
	logger          zerolog.Logger

	mu     sync.RWMutex
	keySet jwk.Set
	kids   map[string]struct{} // known key IDs for fast miss detection

	// loadMu guards loadInFlight so concurrent EnsureLoaded callers either
	// elect a single leader (cold cache, no fetch in flight) or attach to
	// an existing leader's broadcast channel.
	loadMu       sync.Mutex
	loadInFlight *fetchResult

	// onDemandMu makes RefreshIfMissing single-flight; lastOnDemand and
	// onDemandInterval rate-limit it. lastOnDemandErr is the latest
	// on-demand fetch's error, nil once one succeeds.
	onDemandMu       sync.Mutex
	lastOnDemand     time.Time
	lastOnDemandErr  error
	onDemandInterval time.Duration
	// minFetchInterval, when set, spaces every fetch from the last one;
	// a fetch it blocks returns that one's error. See WithMinFetchInterval.
	minFetchInterval time.Duration
	fetchMu          sync.Mutex
	lastFetchAt      time.Time
	lastFetchErr     error

	// validate, when set, inspects the raw fetched document before it is
	// parsed. See WithKeySetValidator.
	validate func(raw []byte) error

	cancel context.CancelFunc
	done   chan struct{}
}

// ErrKeySetRejected wraps the error a WithKeySetValidator function returned for
// a fetched document. Callers match it with errors.Is to tell "the endpoint
// published something we refuse" apart from "the endpoint was unreachable".
var ErrKeySetRejected = errors.New("JWKS document rejected")

// fetchResult is the broadcast handle for an in-flight cold-cache fetch.
// The leader runs the fetch with its own fresh context; followers wait on
// done with their own ctx so they can return on their own deadline rather
// than blocking on whatever timeout the leader chose.
type fetchResult struct {
	done chan struct{} // closed when the fetch completes
	err  error         // populated before close(done); read-only after
}

// Option configures a Client.
type Option func(*Client)

// WithRefreshInterval sets how often the JWKS is refreshed in the background.
// Minimum 30 seconds. Default 5 minutes.
func WithRefreshInterval(d time.Duration) Option {
	return func(c *Client) {
		if d >= minRefreshInterval {
			c.refreshInterval = d
		}
	}
}

// WithOnDemandRefreshInterval sets the minimum time between refreshes
// triggered by an unknown kid. Default 10 seconds; 0 disables the limit.
func WithOnDemandRefreshInterval(d time.Duration) Option {
	return func(c *Client) {
		c.onDemandInterval = d
	}
}

// WithMinFetchInterval spaces every fetch of the set at least d after the
// last one, whatever asked for it: the first load and its retries, a
// background refresh, or an unknown kid. A fetch it blocks returns the last
// fetch's error, so an outage still reads as one. WithOnDemandRefreshInterval
// spaces on-demand fetches only from each other. For protocols that bound
// how often an issuer's set is fetched at all (AAuth: once per minute).
func WithMinFetchInterval(d time.Duration) Option {
	return func(c *Client) {
		c.minFetchInterval = d
	}
}

// WithRequestTimeout sets the timeout for individual JWKS HTTP requests.
// Default 10 seconds.
func WithRequestTimeout(d time.Duration) Option {
	return func(c *Client) {
		if d > 0 {
			c.requestTimeout = d
		}
	}
}

// WithHTTPClient sets a custom HTTP client for JWKS fetching.
func WithHTTPClient(client *http.Client) Option {
	return func(c *Client) {
		c.httpClient = client
	}
}

// WithKeySetValidator installs a check that runs on the RAW bytes of every
// fetched document, before jwk.Parse sees them. Checking the raw JSON rather
// than the parsed set matters for members a parser may drop or keep in ways the
// caller cannot see, such as private-key members on a key set that is supposed
// to be public.
//
// A rejected document is refused as a whole, and the client fails closed: the
// previously cached key set is DISCARDED rather than kept. A published set that
// suddenly carries private key material has exposed that material, so the keys
// it describes can no longer be trusted, and serving the old copy would keep
// them authenticating. The refresh returns an error wrapping ErrKeySetRejected.
// The validator's error is logged and returned, so it must not include key
// material.
func WithKeySetValidator(fn func(raw []byte) error) Option {
	return func(c *Client) {
		c.validate = fn
	}
}

// WithLogger sets the logger for the JWKS client.
func WithLogger(logger zerolog.Logger) Option {
	return func(c *Client) {
		c.logger = logger
	}
}

// New creates a JWKS client that fetches keys from the given URL.
//
// It attempts a best-effort initial fetch with the configured request timeout,
// but does NOT fail if the endpoint is unreachable: a transient cross-service
// startup race (e.g., the issuer's pod hasn't bound its TCP listener yet) used
// to crash callers and is now papered over by the background refresh loop and
// by EnsureLoaded(), which is invoked lazily on the first Verify() call.
//
// Returns an error only for config-level problems (empty URL). Call Close()
// to stop the background refresh.
func New(url string, opts ...Option) (*Client, error) {
	if url == "" {
		return nil, fmt.Errorf("authjwt: JWKSURL is required")
	}

	c := &Client{
		url:             url,
		refreshInterval: defaultRefreshInterval,
		requestTimeout:  defaultRequestTimeout,
		httpClient:      http.DefaultClient,
		logger:          zerolog.Nop(),
		kids:            make(map[string]struct{}),

		onDemandInterval: defaultOnDemandInterval,
		done:             make(chan struct{}),
	}

	for _, opt := range opts {
		opt(c)
	}

	// Best-effort warm-up. A failure here is not fatal: the issuer may be
	// starting in parallel (kind/CI bootstrap, regional failover, simultaneous
	// rolling restart). EnsureLoaded() will retry synchronously on the first
	// Verify() and the background refresh loop will catch it on its next tick.
	if err := c.refresh(context.Background()); err != nil {
		c.logger.Warn().
			Err(err).
			Str("url", url).
			Msg("initial JWKS fetch failed; continuing — will retry on first verify and via background refresh")
	}

	ctx, cancel := context.WithCancel(context.Background())
	c.cancel = cancel
	go c.refreshLoop(ctx)

	return c, nil
}

// KeySet returns the current cached JWKS. Thread-safe.
func (c *Client) KeySet() jwk.Set {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keySet
}

// HasKID returns true if the given key ID is in the current JWKS.
func (c *Client) HasKID(kid string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.kids[kid]
	return ok
}

// EnsureLoaded fetches the JWKS synchronously if the local cache is empty.
// This is the lazy path used on the first Verify() call when the initial
// fetch from New failed (e.g., the issuer's pod was still starting).
//
// Concurrent callers coalesce on a single fetch: exactly one leader runs the
// network request, the rest wait on a broadcast channel. Each waiter respects
// its own ctx — a caller with a 100ms deadline returns on its deadline rather
// than blocking up to requestTimeout for the leader. The fetch itself runs
// with a fresh context so one caller's cancellation doesn't break the result
// for the others.
//
// Returns nil if the cache is populated (already, or by this call).
func (c *Client) EnsureLoaded(ctx context.Context) error {
	if c.populated() {
		return nil
	}

	c.loadMu.Lock()
	if c.populated() {
		c.loadMu.Unlock()
		return nil
	}

	leader := c.loadInFlight == nil
	if leader {
		c.loadInFlight = &fetchResult{done: make(chan struct{})}
	}
	fetch := c.loadInFlight
	c.loadMu.Unlock()

	if leader {
		// Run with a fresh context detached from any single caller. If the
		// caller that triggered the fetch cancels mid-flight, the result is
		// still useful to every other waiter, so we use requestTimeout as
		// the upper bound and let net/http handle cancellation cleanly.
		fetchCtx, cancel := context.WithTimeout(context.Background(), c.requestTimeout)
		fetch.err = c.refresh(fetchCtx)
		cancel()

		// Clear in-flight before broadcasting so a subsequent cold-start
		// (e.g., this fetch failed and a later caller retries) elects a
		// fresh leader instead of attaching to the stale handle.
		c.loadMu.Lock()
		c.loadInFlight = nil
		c.loadMu.Unlock()

		close(fetch.done)
		return fetch.err
	}

	// Follower path. Wait for the leader, but only as long as our own ctx
	// allows. Returning early here does NOT cancel the leader's fetch —
	// the leader keeps going on its detached context and serves whichever
	// other followers are still around to consume the result.
	select {
	case <-fetch.done:
		return fetch.err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// populated reports whether the cache currently holds at least one key.
func (c *Client) populated() bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	return c.keySet != nil && c.keySet.Len() > 0
}

// RefreshIfMissing triggers an immediate JWKS refresh if the given kid is not
// in the current key set. Returns true if the key set changed so the caller
// should retry. This handles key rotation — the first request with a new
// kid triggers a refresh rather than failing.
//
// Concurrent callers share one fetch, and fetches are at least the on-demand
// interval apart: the kid comes from an unverified token, so without the
// limit anyone could make ZeroID fetch the issuer's keys once per request.
func (c *Client) RefreshIfMissing(ctx context.Context, kid string) bool {
	changed, _ := c.RefreshIfMissingErr(ctx, kid)
	return changed
}

// RefreshIfMissingErr is RefreshIfMissing that also says why kid may still
// be missing: the error of the latest on-demand fetch when it failed, by this
// call or, inside the interval, by an earlier one. So a caller can tell a key
// set that lacks kid (nil) from one it could not fetch, and answer an outage
// as one rather than as an unknown key.
func (c *Client) RefreshIfMissingErr(ctx context.Context, kid string) (bool, error) {
	if c.HasKID(kid) {
		return false, nil
	}
	c.onDemandMu.Lock()
	defer c.onDemandMu.Unlock()
	// Another caller may have fetched it while this one waited.
	if c.HasKID(kid) {
		return true, nil
	}
	if c.onDemandInterval > 0 && time.Since(c.lastOnDemand) < c.onDemandInterval {
		return false, c.lastOnDemandErr
	}
	c.lastOnDemand = time.Now()

	c.logger.Info().Str("kid", kid).Msg("unknown kid, refreshing JWKS")
	// Detached from the caller, as EnsureLoaded's fetch is: the result, a
	// failure included, answers other callers until the interval passes, so
	// one that hangs up must not decide it. The request timeout bounds it.
	if err := c.refresh(context.WithoutCancel(ctx)); err != nil {
		c.logger.Error().Err(err).Msg("on-demand JWKS refresh failed")
		c.lastOnDemandErr = err
		return false, err
	}
	c.lastOnDemandErr = nil
	return c.HasKID(kid), nil
}

// Close stops the background refresh goroutine and releases resources.
func (c *Client) Close() {
	c.cancel()
	<-c.done
}

// refresh fetches the set, unless WithMinFetchInterval's floor since the
// last fetch has not passed: then it fetches nothing and returns that
// fetch's error.
func (c *Client) refresh(ctx context.Context) error {
	if c.minFetchInterval <= 0 {
		return c.fetch(ctx)
	}
	// Held across the fetch, so a call made while one is in flight gets its
	// result, not the one before it.
	// ponytail: one lock per key set; fetches are a minute apart, and each
	// is bounded by the request timeout.
	c.fetchMu.Lock()
	defer c.fetchMu.Unlock()
	if !c.lastFetchAt.IsZero() && time.Since(c.lastFetchAt) < c.minFetchInterval {
		return c.lastFetchErr
	}
	c.lastFetchErr = c.fetch(ctx)
	c.lastFetchAt = time.Now()
	return c.lastFetchErr
}

func (c *Client) fetch(ctx context.Context) error {
	fetchCtx, cancel := context.WithTimeout(ctx, c.requestTimeout)
	defer cancel()

	// jwx v4 dropped jwk.Fetch / jwk.WithHTTPClient (the helper moved into
	// the optional jwx-go/jwkfetch companion module). We already manage an
	// http.Client here, so do the GET ourselves and feed the body into
	// jwk.Parse — keeps the dependency footprint flat.
	req, err := http.NewRequestWithContext(fetchCtx, http.MethodGet, c.url, nil)
	if err != nil {
		return fmt.Errorf("build JWKS request: %w", err)
	}
	resp, err := c.httpClient.Do(req)
	if err != nil {
		return fmt.Errorf("fetch JWKS: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("JWKS endpoint returned status %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBodyBytes))
	if err != nil {
		return fmt.Errorf("read JWKS body: %w", err)
	}
	if c.validate != nil {
		if verr := c.validate(body); verr != nil {
			c.mu.Lock()
			c.keySet = nil
			c.kids = make(map[string]struct{})
			c.mu.Unlock()
			return fmt.Errorf("%w: %w", ErrKeySetRejected, verr)
		}
	}

	set, err := jwk.Parse(body)
	if err != nil {
		return fmt.Errorf("parse JWKS: %w", err)
	}

	// SPIFFE bundles publish use=JWT-SVID (JWT-SVID §4). lestrrat-go/jwx's
	// verifier treats anything other than "sig" as non-signing and skips the
	// key, so we normalize on ingest. The spec value is "JWT-SVID" but match
	// case-insensitively in case an upstream emits lowercase. RFC 7517 says
	// use is informational — rewriting it doesn't change what the key is.
	kids := make(map[string]struct{}, set.Len())
	for i := 0; i < set.Len(); i++ {
		key, ok := set.Key(i)
		if !ok {
			continue
		}
		if use, ok := key.KeyUsage(); ok && strings.EqualFold(use, "JWT-SVID") {
			_ = key.Set(jwk.KeyUsageKey, jwk.ForSignature)
		}
		// jwx v4: KeyID() returns (string, present); the index loop is keyed
		// on insertion order, so this is the cleanest way to get a kid string.
		if kid, ok := key.KeyID(); ok {
			kids[kid] = struct{}{}
		}
	}

	c.mu.Lock()
	c.keySet = set
	c.kids = kids
	c.mu.Unlock()

	c.logger.Debug().Int("key_count", set.Len()).Msg("JWKS refreshed")
	return nil
}

func (c *Client) refreshLoop(ctx context.Context) {
	defer close(c.done)
	ticker := time.NewTicker(c.refreshInterval)
	defer ticker.Stop()

	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := c.refresh(ctx); err != nil {
				// A rejected document has already dropped the cached keys
				// (WithKeySetValidator); only an ordinary failure keeps them.
				if errors.Is(err, ErrKeySetRejected) {
					c.logger.Warn().Err(err).Msg("background JWKS refresh rejected the document; cached keys dropped")
				} else {
					c.logger.Warn().Err(err).Msg("background JWKS refresh failed, using cached keys")
				}
			}
		}
	}
}
