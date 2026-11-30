package aauth

import (
	"encoding/json"
	"errors"
	"io"
	"net/http"

	"github.com/rs/zerolog/log"
)

// writeJSON writes v as JSON with status. Every AAuth response is uncacheable:
// they carry tokens or answer about one request.
func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeError writes an AAuth error response (protocol draft, "Error Response
// Format"): an RFC 9457 problem body whose REQUIRED error member is the code,
// with the explanation in detail. Every /ap/* error uses it. (The bridge
// grant is an OAuth token endpoint and keeps RFC 6749 errors.)
func writeError(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]any{"error": code}
	if detail != "" {
		body["detail"] = detail
	}
	_ = json.NewEncoder(w).Encode(body)
}

// verifySigned verifies an /ap/* request: a body of at most maxBody bytes,
// addressed to this Agent Provider's authority, signed (RFC 9421, the AAuth
// profile) under scheme by the key resolve returns. On failure it writes the
// answer (400, or 401 with Signature-Error) and returns ok false.
func (p *Provider) verifySigned(w http.ResponseWriter, r *http.Request, maxBody int, scheme string,
	resolve func(params map[string]any) (JWK, error),
) (body []byte, key JWK, ok bool) {
	body, err := io.ReadAll(io.LimitReader(r.Body, int64(maxBody)+1))
	if err != nil || len(body) > maxBody {
		writeError(w, http.StatusBadRequest, "invalid_request", "the request body is unreadable or too large")
		return nil, JWK{}, false
	}
	authority := requestAuthority(r)
	if authority != p.authority {
		WriteSigError(w, sigErr(ErrCodeInvalidSignature, "this Agent Provider is %s", p.authority))
		return nil, JWK{}, false
	}
	verified, err := VerifyRequest(r, body, VerifyOptions{
		Now:                 p.now(),
		Authority:           authority,
		RequireBodyCoverage: true,
		Schemes:             []string{scheme},
		ResolveKey:          func(_ string, params map[string]any) (JWK, error) { return resolve(params) },
	})
	if err != nil {
		var se *SigError
		if !errors.As(err, &se) {
			se = sigErr(ErrCodeInvalidSignature, "%v", err)
		}
		WriteSigError(w, se)
		return nil, JWK{}, false
	}
	return body, verified.Key, true
}

// jwtParam is the jwt parameter of a jwt or jkt-jwt Signature-Key member.
func jwtParam(params map[string]any, scheme string) (string, error) {
	raw, _ := params["jwt"].(string)
	if raw == "" {
		return "", sigErr(ErrCodeInvalidJWT, "the %s scheme needs a jwt parameter", scheme)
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
	var se *SigError
	var ref *refusal
	switch {
	case err == nil:
		writeJSON(w, http.StatusOK, map[string]any{"agent_token": token, "expires_in": ttl})
	case errors.As(err, &se):
		WriteSigError(w, se)
	case errors.As(err, &ref):
		ref.write(w)
	default:
		log.Error().Err(err).Msg("aauth: " + f.what + " failed")
		writeError(w, f.status, f.code, f.message)
	}
}
