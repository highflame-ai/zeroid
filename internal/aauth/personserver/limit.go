package personserver

import (
	"context"
	"database/sql"
	"errors"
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

// Allow counts a request for key and reports whether it is within the
// limit, and if not, how long until the window ends.
func (l *sharedLimiter) Allow(ctx context.Context, key string) (bool, time.Duration) {
	// The window and the wait are both on the database's clock: a replica's
	// own clock may be off from it.
	count, waitMs, err := rateIncrement(ctx, l.db, key)
	if err != nil {
		log.Warn().Err(err).Str("key", key).Msg("aauth: person server: could not count a request against its rate limit; letting it through")
		return true, 0
	}
	if count > l.perMinute {
		return false, time.Duration(waitMs) * time.Millisecond
	}
	return true, 0
}

// rateIncrement counts one request for key in the current clock minute and
// returns the count and the milliseconds left in the minute.
func rateIncrement(ctx context.Context, db bun.IDB, key string) (count int, waitMs float64, err error) {
	err = db.NewRaw(`INSERT INTO aauth_ps_rate_limits (key, window_start, count)
		VALUES (?, date_trunc('minute', now()), 1)
		ON CONFLICT (key, window_start) DO UPDATE SET count = aauth_ps_rate_limits.count + 1
		RETURNING count, extract(epoch FROM window_start + interval '1 minute' - now()) * 1000`, key).Scan(ctx, &count, &waitMs)
	return count, waitMs, err
}

// rateCount is key's count in the current clock minute.
func rateCount(ctx context.Context, db bun.IDB, key string) (int, error) {
	var n int
	err := db.NewRaw(`SELECT count FROM aauth_ps_rate_limits
		WHERE key = ? AND window_start = date_trunc('minute', now())`, key).Scan(ctx, &n)
	if errors.Is(err, sql.ErrNoRows) {
		return 0, nil
	}
	return n, err
}
