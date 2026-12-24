package worker

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// IdentityExpirer is implemented by IdentityService.SweepExpiredIdentities.
// Defined here so the worker package doesn't have to import service (which
// would create a cycle: service → worker → service).
type IdentityExpirer interface {
	SweepExpiredIdentities(ctx context.Context) (int, error)
}

// CleanupWorker periodically removes expired issued_credentials, proof_tokens,
// and auth_codes rows, and sweeps expired identities into status=deactivated
// via IdentityService.SweepExpiredIdentities (an atomic conditional UPDATE
// claim followed by the existing runDeactivationCleanup cascade).
// Running the cleanup prevents unbounded table growth since credentials have
// a finite TTL. issued_credentials rows are additionally retained until
// their audit_retention_until evidence clock elapses, so the delegation
// graph survives token expiry (two-clock model, mirroring
// signing_credentials). Safe to run multiple instances concurrently —
// DELETE WHERE is idempotent and the DeactivateIfActive claim guarantees
// only one worker fires the cascade per expired identity.
type CleanupWorker struct {
	db              *bun.DB
	backchannelRepo *postgres.BackchannelRequestRepository
	expirer         IdentityExpirer
	interval        time.Duration
	credRetention   time.Duration
	// refreshGrace (nanoseconds) is the configured refresh-token reuse grace
	// window; the refresh-token sweep lags at least this far behind now.
	// Atomic because Server.SetRefreshReuseGrace changes it at runtime.
	refreshGrace atomic.Int64
}

// SetRefreshReuseGrace tells the worker the configured refresh-token reuse
// grace window, so the refresh-token sweep never deletes a rotated-out row
// reuse detection could still consult within that window.
func (w *CleanupWorker) SetRefreshReuseGrace(d time.Duration) {
	w.refreshGrace.Store(int64(max(d, 0)))
}

// refreshTokenRetentionLag is how far behind now the refresh-token sweep's
// expiry cutoff sits: the configured reuse grace window, and never less than
// domain.RefreshTokenReuseGraceWindow.
func (w *CleanupWorker) refreshTokenRetentionLag() time.Duration {
	return max(time.Duration(w.refreshGrace.Load()), domain.RefreshTokenReuseGraceWindow)
}

// NewCleanupWorker creates a cleanup worker with the given tick interval.
// backchannelRepo is required so the worker can flip expired CIBA requests
// to status='expired' (so an in-flight poll sees expired_token before the
// row is reaped) and then delete the resolved rows.
//
// credRetention is how long expired issued_credentials rows are retained
// before deletion. Expired rows are not just garbage: their parent_jti
// edges are the path the cascade-revocation walk takes to reach still-live
// delegated descendants. Deleting a parent row at the moment of expiry
// severs that edge and strands any child that outlives it. token_exchange
// now clamps child expiry to the parent's, so retaining for the max token
// TTL guarantees every edge survives as long as any descendant could —
// including legacy chains issued before the clamp. Callers pass the
// configured token max TTL.
//
// The identity-expiry sweep is wired separately via SetIdentityExpirer
// after IdentityService is constructed.
func NewCleanupWorker(db *bun.DB, backchannelRepo *postgres.BackchannelRequestRepository, interval, credRetention time.Duration) *CleanupWorker {
	// A negative retention would make now.Add(-credRetention) a FUTURE
	// cutoff and the worker would delete unexpired credentials. Clamp to
	// zero so a misconfigured max TTL degrades to delete-at-expiry, never
	// delete-before-expiry.
	if credRetention < 0 {
		credRetention = 0
	}
	return &CleanupWorker{db: db, backchannelRepo: backchannelRepo, interval: interval, credRetention: credRetention}
}

// SetIdentityExpirer installs the identity-expiry sweep callback. Nil
// disables the sweep (the row-cleanup steps still run). Wired in server.go
// after IdentityService is constructed.
func (w *CleanupWorker) SetIdentityExpirer(e IdentityExpirer) {
	w.expirer = e
}

// Run starts the cleanup loop and blocks until ctx is cancelled.
func (w *CleanupWorker) Run(ctx context.Context) {
	log.Info().Dur("interval", w.interval).Msg("Cleanup worker started")
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()

	// Run immediately on start, then on every tick.
	w.RunOnce(ctx)

	for {
		select {
		case <-ticker.C:
			w.RunOnce(ctx)
		case <-ctx.Done():
			log.Info().Msg("Cleanup worker stopped")
			return
		}
	}
}

// RunOnce executes one cleanup pass. Exported so integration tests can
// drive a deterministic sweep without spinning up the periodic loop.
func (w *CleanupWorker) RunOnce(ctx context.Context) {
	now := time.Now()

	// Delete expired credentials regardless of revocation status, but only
	// once BOTH clocks have elapsed:
	//   - expires_at + credRetention — the cascade-walk clock: parent_jti
	//     edges on expired rows are still needed by the cascade-revocation
	//     walk to reach live descendants (see NewCleanupWorker);
	//   - audit_retention_until — the evidence clock: the delegation graph
	//     (WalkUp/WalkDown/ListChains) reads expired rows within the audit
	//     window, so historical chains stay answerable long after expiry.
	// Rows written before migration 037 carry NULL audit_retention_until and
	// fall back to the legacy expires_at-only rule. Backed by
	// idx_issued_credentials_expires_at + idx_issued_credentials_retention.
	credRes, err := w.db.NewDelete().
		TableExpr("issued_credentials").
		Where("expires_at < ?", now.Add(-w.credRetention)).
		Where("(audit_retention_until IS NULL OR audit_retention_until < ?)", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired credentials")
	} else if n, err := credRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired credentials")
	}

	proofRes, err := w.db.NewDelete().
		TableExpr("proof_tokens").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired proof tokens")
	} else if n, err := proofRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired proof tokens")
	}

	// Delete consumed auth codes past their expiry (single-use enforcement records).
	authCodeRes, err := w.db.NewDelete().
		TableExpr("auth_codes").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired auth codes")
	} else if n, err := authCodeRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired auth codes")
	}

	// DPoP JTIs are only needed within the freshness window (RFC 9449 §4.2).
	// Purge expired rows to prevent unbounded table growth under high
	// token-request volume.
	dpopRes, err := w.db.NewDelete().
		TableExpr("dpop_jti").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired dpop jti records")
	} else if n, err := dpopRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired dpop jti records")
	}

	// ID-JAG redeemed jti records are only needed within the
	// grant's own freshness window: past expires_at (the ID-JAG exp) the grant
	// would fail its exp check before the jti is ever consulted, so the row is
	// no longer load-bearing. Purge expired rows to bound table growth under
	// high ID-JAG redemption volume — same single-use sweep as dpop_jti above.
	idJAGRes, err := w.db.NewDelete().
		TableExpr("id_jag_jti").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired id_jag jti records")
	} else if n, err := idJAGRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired id_jag jti records")
	}

	// AAuth bootstrap redemptions (internal/aauth/agentprovider) bind a
	// workload assertion to the agent key that redeemed it, only until the
	// assertion expires.
	aauthRes, err := w.db.NewDelete().
		TableExpr("aauth_bootstrap_redemptions").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired aauth bootstrap redemptions")
	} else if n, err := aauthRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired aauth bootstrap redemptions")
	}

	// AAuth enrollments may refresh only until they expire.
	enrRes, err := w.db.NewDelete().
		TableExpr("aauth_enrollments").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired aauth enrollments")
	} else if n, err := enrRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired aauth enrollments")
	}

	// AAuth person-server revocations matter only until the token expires:
	// past that, the person server no longer honours it anyway.
	psRes, err := w.db.NewDelete().
		TableExpr("aauth_ps_revocations").
		Where("expires_at < ?", now).
		Exec(ctx)
	if err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired aauth person-server revocations")
	} else if n, err := psRes.RowsAffected(); err == nil && n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired aauth person-server revocations")
	}

	// AAuth Person Server state: a pending request answers 410 Gone for a
	// day after it expires; a remembered consent, a received revocation and
	// a remote token's link end at their expiry.
	for table, before := range map[string]time.Time{
		"aauth_ps_pending": now.Add(-24 * time.Hour), "aauth_ps_consents": now,
		"aauth_ps_revocations_received": now, "aauth_ps_remote_issued": now,
	} {
		res, err := w.db.NewDelete().TableExpr(table).Where("expires_at < ?", before).Exec(ctx)
		if err != nil {
			log.Error().Err(err).Str("table", table).Msg("Cleanup: failed to delete expired aauth person-server rows")
		} else if n, err := res.RowsAffected(); err == nil && n > 0 {
			log.Info().Int64("count", n).Str("table", table).Msg("Cleanup: deleted expired aauth person-server rows")
		}
	}

	// The Person Server's rate-limit windows matter only while they last.
	if _, err := w.db.NewDelete().TableExpr("aauth_ps_rate_limits").Where("window_start < ?", now.Add(-2*time.Minute)).Exec(ctx); err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete old aauth person-server rate-limit windows")
	}

	// Refresh tokens: under rotation every refresh inserts a successor row and
	// revokes its predecessor, so the table grows linearly with token traffic
	// if never swept. Delete rows whose expires_at is past now minus
	// refreshTokenRetentionLag. Reuse detection (service/refresh_token.go)
	// looks up rotated-out rows, both to recognise a concurrent retry within
	// the reuse grace window and to revoke the family after it. A rotated-out
	// row keeps its original expires_at, so it remains consultable for the
	// token's whole lifetime; the lag (never shorter than the configured grace
	// window) keeps a row rotated just before its expiry for the whole window,
	// and keeps the sweep from racing a lookup at the instant of expiry.
	refreshRepo := postgres.NewRefreshTokenRepository(w.db)
	if n, err := refreshRepo.DeleteExpired(ctx, now.Add(-w.refreshTokenRetentionLag())); err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to delete expired refresh tokens")
	} else if n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: deleted expired refresh tokens")
	}

	// Signing credentials: prune non-revoked rows whose audit-retention window
	// has fully elapsed. Revoked rows are retained as a tamper-evidence trail.
	// Backed by idx_signing_credentials_retention (023).
	signingRepo := postgres.NewSigningCredentialRepository(w.db)
	if n, err := signingRepo.PruneExpiredRetention(ctx, now); err != nil {
		log.Error().Err(err).Msg("Cleanup: failed to prune expired signing credentials")
	} else if n > 0 {
		log.Info().Int64("count", n).Msg("Cleanup: pruned expired signing credentials")
	}

	// CIBA backchannel requests:
	//   1. Flip pending → expired so an in-flight poll sees expired_token.
	//   2. Reap unresolved rows past expires_at, and resolved rows once the
	//      resolved-retention window has passed (see DeleteExpired).
	// Order matters: sweep first, delete second.
	if w.backchannelRepo != nil {
		if n, err := w.backchannelRepo.SweepExpired(ctx, now); err != nil {
			log.Error().Err(err).Msg("Cleanup: failed to sweep expired backchannel auth requests")
		} else if n > 0 {
			log.Info().Int64("count", n).Msg("Cleanup: marked backchannel auth requests expired")
		}
		if n, err := w.backchannelRepo.DeleteExpired(ctx, now); err != nil {
			log.Error().Err(err).Msg("Cleanup: failed to delete expired backchannel auth requests")
		} else if n > 0 {
			log.Info().Int64("count", n).Msg("Cleanup: deleted expired backchannel auth requests")
		}
	}

	// Identity-expiry sweep. Runs after the row-deletes so that any tokens
	// cascade-revoked by the sweep are recorded as revocations rather than
	// being silently cleared by the credential-expiry delete above.
	if w.expirer != nil {
		if _, err := w.expirer.SweepExpiredIdentities(ctx); err != nil {
			log.Error().Err(err).Msg("Cleanup: identity-expiry sweep failed")
		}
	}
}
