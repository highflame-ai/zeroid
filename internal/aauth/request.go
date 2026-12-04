package aauth

import (
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/rs/zerolog/log"
)

// WriteCacheableJSON writes v as JSON that a client may cache for five
// minutes: metadata and JWKS documents. Only the client: a shared cache could
// keep serving a JWKS without the new key after a rotation, while a verifier
// that sees an unknown kid refetches.
func WriteCacheableJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=300")
	_ = json.NewEncoder(w).Encode(v)
}

// RequestAuthority is @authority as this server was reached, from the URL
// RequestURLMiddleware recorded (which honours the configured forwarded-header
// trust), lower case and without a default port.
//
// :443 is dropped whatever scheme was recorded: an AAuth role is https by
// definition, and a TLS-terminating proxy whose forwarded scheme isn't
// trusted still forwards Host with it.
func RequestAuthority(r *http.Request) string {
	host := r.Host
	if eff := middleware.EffectiveRequestURL(r.Context()); eff != "" {
		if u, err := url.Parse(eff); err == nil && u.Host != "" {
			host = u.Host
		}
	}
	return NormalizeAuthority(host)
}

// NormalizeAuthority is @authority as the profile compares it: lower case,
// without the https default port.
func NormalizeAuthority(host string) string {
	host = strings.ToLower(host)
	if h, port, ok := strings.Cut(host, ":"); ok && port == "443" {
		return h
	}
	return host
}

// VerifySigned verifies a request to an AAuth role: a body of at most maxBody
// bytes, addressed to authority (the role's host), signed (RFC 9421, the
// AAuth profile) under scheme by the key resolve returns, as of now. On
// failure it writes the answer (400, or 401 with Signature-Error) and
// returns ok false.
func VerifySigned(w http.ResponseWriter, r *http.Request, maxBody int, authority string, now time.Time, scheme string,
	resolve func(params map[string]any) (JWK, error),
) (body []byte, key JWK, ok bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
	if err != nil || len(body) > maxBody {
		WriteError(w, http.StatusBadRequest, "invalid_request", "the request body is unreadable or too large")
		return nil, JWK{}, false
	}
	if got := RequestAuthority(r); got != authority {
		WriteSigError(w, SigErr(ErrCodeInvalidSignature, "this server is %s", authority))
		return nil, JWK{}, false
	}
	verified, err := VerifyRequest(r, body, VerifyOptions{
		Now:                 now,
		Authority:           authority,
		RequireBodyCoverage: true,
		Schemes:             []string{scheme},
		ResolveKey:          func(_ string, params map[string]any) (JWK, error) { return resolve(params) },
	})
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			log.Error().Err(err).Msg("aauth: a request's key could not be checked")
			WriteError(w, http.StatusInternalServerError, "server_error", "")
			return nil, JWK{}, false
		}
		var se *SigError
		if !errors.As(err, &se) {
			se = SigErr(ErrCodeInvalidSignature, "%v", err)
		}
		WriteSigError(w, se)
		return nil, JWK{}, false
	}
	return body, verified.Key, true
}

// ErrUnavailable marks a failure to check a request's key that is ZeroID's
// (a database or key-fetch failure), not the caller's: VerifySigned answers
// it 500, which a caller retries, never a refusal it may take as final.
var ErrUnavailable = errors.New("unavailable")

// JWTParam is the jwt parameter of a jwt or jkt-jwt Signature-Key member.
func JWTParam(params map[string]any, scheme string) (string, error) {
	raw, _ := params["jwt"].(string)
	if raw == "" {
		return "", SigErr(ErrCodeInvalidJWT, "the %s scheme needs a jwt parameter", scheme)
	}
	return raw, nil
}

// Detached is ctx without its cancellation, bounded by d: for work that must
// finish once begun (an issuance and its bookkeeping) even if the client
// goes away.
func Detached(ctx context.Context, d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), d)
}

// VerifyAgentRequest verifies a request an agent signs under the jwt scheme
// with its agent token: VerifySigned, with the token verified by verify and
// bound to the key that signed. An expired token is expired_jwt, any other
// failure of verify invalid_jwt. On failure it writes the answer and
// returns ok false.
func VerifyAgentRequest(w http.ResponseWriter, r *http.Request, maxBody int, authority string, now time.Time,
	verify func(raw string, now time.Time) (*AgentClaims, error),
) (body []byte, agent *AgentClaims, ok bool) {
	body, _, ok = VerifySigned(w, r, maxBody, authority, now, "jwt", func(params map[string]any) (JWK, error) {
		raw, err := JWTParam(params, "jwt")
		if err != nil {
			return JWK{}, err
		}
		c, err := verify(raw, now)
		if errors.Is(err, ErrUnavailable) {
			return JWK{}, err
		}
		if errors.Is(err, ErrAgentTokenExpired) {
			return JWK{}, SigErr(ErrCodeExpiredJWT, "the agent token has expired")
		}
		if err != nil {
			return JWK{}, SigErr(ErrCodeInvalidJWT, "not an agent token this server accepts: %v", err)
		}
		agent = c
		return c.Cnf, nil
	})
	return body, agent, ok
}
