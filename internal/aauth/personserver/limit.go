package personserver

import (
	"context"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"
)

// sharedLimiter allows perMinute requests per key in each clock minute,
// counted in Postgres so every replica shares one budget. A failure to
// count lets the request through: a limiter outage must not refuse every
// agent.
type sharedLimiter struct {
	db        *bun.DB
	perMinute int
}

// Refund gives back one request Allow counted for key in this window.
func (l *sharedLimiter) Refund(ctx context.Context, key string) {
	if _, err := l.db.NewRaw(`UPDATE aauth_ps_rate_limits SET count = count - 1
		WHERE key = ? AND window_start = date_trunc('minute', now()) AND count > 0`, key).Exec(ctx); err != nil {
		log.Warn().Err(err).Str("key", key).Msg("aauth: person server: could not refund a counted request")
	}
}

// Allow counts a request for key and reports whether it is within the
// limit, and if not, how long until the window ends.
func (l *sharedLimiter) Allow(ctx context.Context, key string) (bool, time.Duration) {
	// The window and the wait are both on the database's clock: a replica's
	// own clock may be off from it.
	var count int
	var waitMs float64
	err := l.db.NewRaw(`INSERT INTO aauth_ps_rate_limits (key, window_start, count)
		VALUES (?, date_trunc('minute', now()), 1)
		ON CONFLICT (key, window_start) DO UPDATE SET count = aauth_ps_rate_limits.count + 1
		RETURNING count, extract(epoch FROM window_start + interval '1 minute' - now()) * 1000`, key).Scan(ctx, &count, &waitMs)
	if err != nil {
		log.Warn().Err(err).Str("key", key).Msg("aauth: person server: could not count a request against its rate limit; letting it through")
		return true, 0
	}
	if count > l.perMinute {
		return false, time.Duration(waitMs) * time.Millisecond
	}
	return true, 0
}
