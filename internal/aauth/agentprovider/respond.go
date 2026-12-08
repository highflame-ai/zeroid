package agentprovider

import (
	"errors"
	"net/http"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// failure is an endpoint's answer to a server-side failure.
type failure struct {
	status        int
	code, message string
	what          string // for the log
}

// respondIssued answers an issuance: the agent token, or the error as a
// signature failure (401, Signature-Error), a refusal (its status, 403 by
// default, never with Signature-Error), or f.
func respondIssued(w http.ResponseWriter, r *http.Request, token string, ttl int, err error, f failure) {
	var se *aauth.SigError
	var ref *refusal
	switch {
	case err == nil:
		aauth.WriteJSON(w, http.StatusOK, map[string]any{"agent_token": token, "expires_in": ttl})
	case errors.As(err, &se):
		aauth.WriteSigError(w, r, se)
	case errors.As(err, &ref):
		ref.write(w, r)
	default:
		id := aauth.TraceID(r)
		log.Error().Err(err).Str("error_trace_id", id).Msg("aauth: " + f.what + " failed")
		aauth.WriteErrorWithTrace(w, id, f.status, f.code, f.message)
	}
}

// rateLimited is the refusal past the limit: 429 rate_limited with
// Retry-After (protocol draft, error codes).
func rateLimited(wait time.Duration) *refusal {
	return &refusal{code: "rate_limited", status: 429, retryAfter: aauth.RetrySeconds(wait),
		description: aauth.RateLimitedDetail}
}
