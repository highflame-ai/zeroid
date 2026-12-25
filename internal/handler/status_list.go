package handler

import (
	"net/http"
	"strconv"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/rs/zerolog/log"
)

// statusListPath is where the deployment publishes its OAuth Token Status List.
// It is fixed, and status_list.uri must resolve to it: the claim names the URL
// a verifier fetches, and the list token's sub must be that same URL.
const statusListPath = "/oauth2/status-list"

// registerStatusListRoute serves the status list, and only when the deployment
// publishes one. A deployment without a list must not answer the URL that its
// tokens would otherwise point verifiers at.
func (a *API) registerStatusListRoute(router chi.Router) {
	if a.statusListSvc == nil {
		return
	}

	router.Get(statusListPath, a.statusListHandler)
}

// statusListHandler answers with a signed status list token
// (draft-ietf-oauth-status-list §4.1). The body is a JWT rather than JSON, so
// this route is registered outside the huma operations the rest of the OAuth
// surface uses.
func (a *API) statusListHandler(w http.ResponseWriter, r *http.Request) {
	token, expiresAt, err := a.statusListSvc.Token(r.Context())
	if err != nil {
		log.Error().Err(err).Msg("failed to build the token status list")

		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusInternalServerError)
		_, _ = w.Write([]byte(`{"error":"server_error","error_description":"the status list is unavailable"}`))

		return
	}

	maxAge := int(time.Until(expiresAt).Seconds())
	if maxAge < 0 {
		maxAge = 0
	}

	w.Header().Set("Content-Type", "application/statuslist+jwt")
	w.Header().Set("Cache-Control", "public, max-age="+strconv.Itoa(maxAge))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(token))
}
