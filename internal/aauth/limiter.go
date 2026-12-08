package aauth

import (
	"net/http"
	"strconv"
	"sync"
	"time"
)

// DefaultRequestsPerMinute bounds each limited key's requests when none is
// configured.
const DefaultRequestsPerMinute = 60

// Limiter is a fixed-window request limit per key, counted only once the key
// is known to ZeroID: a workload subject at /ap/token, a parent agent at
// /ap/subagent, an enrolled durable key at /ap/refresh.
// Keys are identities that have already authenticated, so a caller cannot
// spread itself over fresh keys (anyone can make an hwk key, so a limit on
// that would bound nothing), and an unauthenticated flood is left to the
// ingress.
//
// ponytail: in-process, so N replicas allow N times the limit; the Person
// Server's Postgres-backed limiter (personserver.sharedLimiter) is the
// upgrade if that matters here.
type Limiter struct {
	perMinute int
	now       func() time.Time

	mu        sync.Mutex
	windows   map[string]*window
	nextPrune time.Time
}

type window struct {
	start time.Time
	count int
}

// NewLimiter allows perMinute requests per key (DefaultRequestsPerMinute when
// zero or less) in each minute of now.
func NewLimiter(perMinute int, now func() time.Time) *Limiter {
	if perMinute <= 0 {
		perMinute = DefaultRequestsPerMinute
	}
	return &Limiter{perMinute: perMinute, now: now, windows: map[string]*window{}}
}

// Allow counts a request for key and reports whether it is within the limit,
// and if not, how long until the window resets.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	if !now.Before(l.nextPrune) {
		for k, w := range l.windows {
			if now.Sub(w.start) >= time.Minute {
				delete(l.windows, k)
			}
		}
		l.nextPrune = now.Add(time.Minute)
	}
	w, ok := l.windows[key]
	if !ok || now.Sub(w.start) >= time.Minute {
		w = &window{start: now}
		l.windows[key] = w
	}
	if w.count >= l.perMinute {
		return false, time.Minute - now.Sub(w.start)
	}
	w.count++
	return true, 0
}

// RetrySeconds is wait as a Retry-After value: whole seconds, rounded up,
// at least one.
func RetrySeconds(wait time.Duration) int {
	return max(int((wait+time.Second-1)/time.Second), 1)
}

// RateLimitedDetail is the detail of every AAuth 429.
const RateLimitedDetail = "too many requests; retry later"

// WriteRateLimited answers a request past its limit: 429 with code (the
// protocol's rate_limited, or slow_down for a poll) and Retry-After.
func WriteRateLimited(w http.ResponseWriter, r *http.Request, code string, wait time.Duration) {
	w.Header().Set("Retry-After", strconv.Itoa(RetrySeconds(wait)))
	WriteError(w, r, http.StatusTooManyRequests, code, RateLimitedDetail)
}
