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
// Every error also carries error_trace_id, an RFC 9457 extension member: the
// request's id, which ZeroID's request log records as request_id. A refusal
// is logged here at debug only, since the request log already records its
// status; a failure is logged with its cause (WriteFailure).
func WriteError(w http.ResponseWriter, r *http.Request, status int, code, detail string) {
	id := traceID(r)
	log.Debug().Str("request_id", id).Int("status", status).Str("error", code).Str("detail", detail).
		Msg("aauth: error response")
	writeProblem(w, id, status, code, detail)
}

// WriteServerError is WriteFailure answering 500 server_error.
func WriteServerError(w http.ResponseWriter, r *http.Request, what string, err error) {
	WriteFailure(w, r, http.StatusInternalServerError, "server_error", "", what, err)
}

// WriteFailure logs err under what and answers status and code, the request's
// id on both, so the caller's error_trace_id leads to the cause. The cause is
// never sent.
func WriteFailure(w http.ResponseWriter, r *http.Request, status int, code, detail, what string, err error) {
	id := traceID(r)
	log.Error().Err(err).Str("request_id", id).Msg("aauth: " + what)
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

// traceID is r's request id (chi's RequestID middleware), else a fresh one.
func traceID(r *http.Request) string {
	if r != nil {
		if id := chimiddleware.GetReqID(r.Context()); id != "" {
			return id
		}
	}
	b := make([]byte, 16)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

// LogUnreadMembers logs the names of the request members endpoint does not
// read yet. Names only: a value may carry a credential.
func LogUnreadMembers[V any](endpoint string, members map[string]V) {
	if len(members) > 0 {
		log.Info().Strs("members", slices.Sorted(maps.Keys(members))).
			Msg("aauth: a " + endpoint + " request carried members ZeroID does not read yet")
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
