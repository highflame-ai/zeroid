package agentprovider

import (
	"errors"
	"io"
	"net/http"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// verifySigned verifies an /ap/* request: a body of at most maxBody bytes,
// addressed to this Agent Provider's authority, signed (RFC 9421, the AAuth
// profile) under scheme by the key resolve returns. On failure it writes the
// answer (400, or 401 with Signature-Error) and returns ok false.
func (p *Provider) verifySigned(w http.ResponseWriter, r *http.Request, maxBody int, scheme string,
	resolve func(params map[string]any) (aauth.JWK, error),
) (body []byte, key aauth.JWK, ok bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
	if err != nil || len(body) > maxBody {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "the request body is unreadable or too large")
		return nil, aauth.JWK{}, false
	}
	authority := requestAuthority(r)
	if authority != p.authority {
		aauth.WriteSigError(w, aauth.SigErr(aauth.ErrCodeInvalidSignature, "this Agent Provider is %s", p.authority))
		return nil, aauth.JWK{}, false
	}
	verified, err := aauth.VerifyRequest(r, body, aauth.VerifyOptions{
		Now:                 p.now(),
		Authority:           authority,
		RequireBodyCoverage: true,
		Schemes:             []string{scheme},
		ResolveKey:          func(_ string, params map[string]any) (aauth.JWK, error) { return resolve(params) },
	})
	if err != nil {
		var se *aauth.SigError
		if !errors.As(err, &se) {
			se = aauth.SigErr(aauth.ErrCodeInvalidSignature, "%v", err)
		}
		aauth.WriteSigError(w, se)
		return nil, aauth.JWK{}, false
	}
	return body, verified.Key, true
}

// jwtParam is the jwt parameter of a jwt or jkt-jwt Signature-Key member.
func jwtParam(params map[string]any, scheme string) (string, error) {
	raw, _ := params["jwt"].(string)
	if raw == "" {
		return "", aauth.SigErr(aauth.ErrCodeInvalidJWT, "the %s scheme needs a jwt parameter", scheme)
	}
	return raw, nil
}

// failure is an endpoint's answer to a server-side failure.
type failure struct {
	status        int
	code, message string
	what          string // for the log
}

// respondIssued answers an issuance: the agent token, or the error as a
// signature failure (401, Signature-Error), a refusal (its status, 403 by
// default, never with Signature-Error), or f.
func respondIssued(w http.ResponseWriter, token string, ttl int, err error, f failure) {
	var se *aauth.SigError
	var ref *refusal
	switch {
	case err == nil:
		aauth.WriteJSON(w, http.StatusOK, map[string]any{"agent_token": token, "expires_in": ttl})
	case errors.As(err, &se):
		aauth.WriteSigError(w, se)
	case errors.As(err, &ref):
		ref.write(w)
	default:
		log.Error().Err(err).Msg("aauth: " + f.what + " failed")
		aauth.WriteError(w, f.status, f.code, f.message)
	}
}
