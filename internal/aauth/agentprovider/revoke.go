package agentprovider

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

// detached is a context that outlives the request (a client that
// disconnects must not cut bookkeeping or issuance short), bounded by d.
func detached(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

// confirmParent re-checks, once a child token is issued but before it is
// handed out, that what it hangs from is still live: a revoke's cascade may
// have run between the first check and the child's insert, and missed it.
// check reports the parent dead with a refusal, a signature error or a 4xx
// OAuth error, or fails to read with anything else. Either way the caller
// hands the child out to no one, and the child is revoked, as the cascade
// would have, so it holds nothing (a live sub-agent counts against its
// parent's cap). Except, with keepOnReadFailure, when check failed to read:
// a refreshed token revoked then would cut off its enrollment's durable key
// (rootLive counts it), for a passing database error.
func (p *Provider) confirmParent(ctx context.Context, child *domain.IssuedCredential, reason string,
	keepOnReadFailure bool, check func(context.Context) error,
) error {
	bctx, cancel := detached(ctx, 5*time.Second)
	defer cancel()
	err := check(bctx)
	if err != nil && (parentDead(err) || !keepOnReadFailure) {
		p.revokeUndelivered(bctx, child, reason)
	}
	return err
}

// parentDead reports whether a parent check's error says the parent is no
// longer live, as opposed to a failure to read it.
func parentDead(err error) bool {
	var oe *service.OAuthError
	if errors.As(err, &oe) {
		return oe.HTTPStatus < http.StatusInternalServerError
	}
	var se *aauth.SigError
	var ref *refusal
	return errors.As(err, &se) || errors.As(err, &ref)
}

// revokeUndelivered revokes a token that was issued but never handed out,
// retrying a few times; a failure is only logged, since no one holds it. Its
// person-server record goes too: no person server ever saw it.
func (p *Provider) revokeUndelivered(ctx context.Context, row *domain.IssuedCredential, reason string) {
	if _, err := p.db.NewRaw(`DELETE FROM aauth_ps_revocations WHERE jti = ?`, row.JTI).Exec(ctx); err != nil {
		log.Warn().Err(err).Str("jti", row.JTI).Msg("aauth: could not drop the person-server record of a token never handed out")
	}
	var err error
	for attempt := 0; attempt < 3; attempt++ {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return
			case <-time.After(time.Duration(attempt) * 200 * time.Millisecond):
			}
		}
		if err = p.creds.RevokeCredential(ctx, row.ID, row.AccountID, row.ProjectID, reason); err == nil {
			return
		}
	}
	log.Warn().Err(err).Str("jti", row.JTI).Str("reason", reason).Msg("aauth: could not revoke a token that was never handed out")
}
