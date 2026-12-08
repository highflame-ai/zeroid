package aauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"net/http"

	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/rs/zerolog/log"
)

// WriteJSON writes v as JSON with status. Every AAuth response is uncacheable:
// they carry tokens or answer about one request.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// WriteError writes an AAuth error response (protocol draft, "Error Response
// Format"): an RFC 9457 problem body whose REQUIRED error member is the code,
// with the explanation in detail. Every AAuth role endpoint uses it. (The
// bridge grant is an OAuth token endpoint and keeps RFC 6749 errors.)
//
// Every error also carries error_trace_id, an RFC 9457 extension member: the
// request's id, the one ZeroID's request log records, logged here with the
// status and code. A caller quoting it finds the request and why it failed.
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	id := TraceID(r)
	log.Info().Str("error_trace_id", id).Int("status", status).Str("error", code).Str("detail", detail).
		Msg("aauth: error response")
	writeProblem(w, id, status, code, detail)
}

// WriteServerError logs err under what and answers 500 server_error, its
// error_trace_id on both, so the caller's id leads to the cause. The cause is
// never sent.
func WriteServerError(w http.ResponseWriter, r *http.Request, what string, err error) {
	id := TraceID(r)
	log.Error().Err(err).Str("error_trace_id", id).Msg("aauth: " + what)
	writeProblem(w, id, http.StatusInternalServerError, "server_error", "")
}

// WriteErrorWithTrace writes an error response under a trace id the caller
// has already logged with the cause.
func WriteErrorWithTrace(w http.ResponseWriter, traceID string, status int, code, detail string) {
	writeProblem(w, traceID, status, code, detail)
}

func writeProblem(w http.ResponseWriter, traceID string, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]any{"error": code, "error_trace_id": traceID}
	if detail != "" {
		body["detail"] = detail
	}
	_ = json.NewEncoder(w).Encode(body)
}

// TraceID is r's request id (chi's RequestID middleware), else a fresh one.
func TraceID(r *http.Request) string {
	if r != nil {
		if id := chimiddleware.GetReqID(r.Context()); id != "" {
			return id
		}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// DisplayMetadata are the optional display members of an AAuth role's
// metadata document (aauth-agent.json, aauth-person.json): what a person
// is shown about the server. Empty values are left out.
type DisplayMetadata struct {
	Name             string `json:"name,omitempty"`
	Description      string `json:"description,omitempty"`
	LogoURI          string `json:"logo_uri,omitempty"`
	LogoDarkURI      string `json:"logo_dark_uri,omitempty"`
	DocumentationURI string `json:"documentation_uri,omitempty"`
	TOSURI           string `json:"tos_uri,omitempty"`
	PolicyURI        string `json:"policy_uri,omitempty"`
}
