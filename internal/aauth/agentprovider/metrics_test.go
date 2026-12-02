package agentprovider

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

func TestObservedClassifiesResponses(t *testing.T) {
	cases := []struct {
		name          string
		write         func(w http.ResponseWriter)
		outcome, code string
	}{
		{"issued", func(w http.ResponseWriter) { aauth.WriteJSON(w, http.StatusOK, map[string]any{"agent_token": "t"}) }, "issued", ""},
		{"signature", func(w http.ResponseWriter) { aauth.WriteSigError(w, aauth.SigErr(aauth.ErrCodeRevokedJWT, "revoked")) }, "signature_error", "revoked_jwt"},
		{"refused", func(w http.ResponseWriter) { aauth.WriteError(w, http.StatusForbidden, "denied", "no") }, "refused", "denied"},
		{"rate limited", func(w http.ResponseWriter) { aauth.WriteError(w, http.StatusTooManyRequests, "rate_limited", "") }, "rate_limited", "rate_limited"},
		{"error", func(w http.ResponseWriter) { aauth.WriteError(w, http.StatusInternalServerError, "server_error", "") }, "error", "server_error"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			out := httptest.NewRecorder()
			tc.write(out)
			if outcome, code := classify(out.Code, out.Header(), out.Body.Bytes()); outcome != tc.outcome || code != tc.code {
				t.Fatalf("got %s/%q, want %s/%q", outcome, code, tc.outcome, tc.code)
			}
		})
	}
}
