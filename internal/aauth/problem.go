package aauth

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json/v2"
	"maps"
	"net/http"
	"slices"

	chimiddleware "github.com/go-chi/chi/v5/middleware"
	"github.com/rs/zerolog/log"
)

// WriteJSON writes v as JSON with status. Every AAuth response is uncacheable:
// they carry tokens or answer about one request.
func WriteJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.MarshalWrite(w, v)
}

// WriteError writes an AAuth error response (protocol draft, "Error Response
// Format"): an RFC 9457 problem body whose REQUIRED error member is the code,
// with the explanation in detail. Every AAuth role endpoint uses it. (The
// bridge grant is an OAuth token endpoint and keeps RFC 6749 errors.)
//
// Every error also carries error_trace_id, an RFC 9457 extension member: a
// fresh random id that only ZeroID makes, logged with the error and with the
// request's id (chi's RequestID), which links it to the request log. The
// request id itself is not sent back: a caller can set it (X-Request-Id).
// A failure is also logged with its cause (WriteFailure).
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	id := newTraceID()
	log.Warn().Str("error_trace_id", id).Str("request_id", requestID(r)).Int("status", status).
		Str("code", code).Str("detail", detail).Msg("aauth: error response")
	writeProblem(w, id, status, code, detail)
}

// WriteServerError is WriteFailure answering 500 server_error.
func WriteServerError(w http.ResponseWriter, r *http.Request, what string, err error) {
	WriteFailure(w, r, http.StatusInternalServerError, "server_error", "", what, err)
}

// WriteFailure logs err under what and answers status and code, with one
// error_trace_id on both, so the caller's id leads to the cause. The cause is
// never sent.
func WriteFailure(w http.ResponseWriter, r *http.Request, status int, code, detail, what string, err error) {
	id := newTraceID()
	log.Error().Err(err).Str("error_trace_id", id).Str("request_id", requestID(r)).Int("status", status).
		Str("code", code).Msg("aauth: " + what)
	writeProblem(w, id, status, code, detail)
}

func writeProblem(w http.ResponseWriter, traceID string, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]any{"error": code, "error_trace_id": traceID}
	if detail != "" {
		body["detail"] = detail
	}
	_ = json.MarshalWrite(w, body)
}

// newTraceID is a fresh error_trace_id: 128 random bits, hex.
func newTraceID() string {
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// requestID is r's id from chi's RequestID middleware, for the log only.
func requestID(r *http.Request) string {
	if r == nil {
		return ""
	}
	return chimiddleware.GetReqID(r.Context())
}

// LogExtraMembers logs the names of the request members beyond those the
// protocol defines for endpoint. They are kept on the parsed request, where
// a policy may use them. Names only: a value may carry a credential.
func LogExtraMembers[V any](endpoint string, members map[string]V) {
	if len(members) > 0 {
		log.Info().Strs("members", slices.Sorted(maps.Keys(members))).
			Msg("aauth: a " + endpoint + " request carried members beyond the protocol's")
	}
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
