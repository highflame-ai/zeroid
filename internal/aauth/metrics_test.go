package aauth

import (
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestObservedClassifiesResponses(t *testing.T) {
	cases := []struct {
		name          string
		write         func(w http.ResponseWriter)
		outcome, code string
	}{
		{"issued", func(w http.ResponseWriter) { WriteJSON(w, http.StatusOK, map[string]any{"agent_token": "t"}) }, "issued", ""},
		{"pending", func(w http.ResponseWriter) { WriteJSON(w, http.StatusAccepted, map[string]any{"status": "pending"}) }, "pending", ""},
		{"signature", func(w http.ResponseWriter) { WriteSigError(w, nil, SigErr(ErrCodeRevokedJWT, "revoked")) }, "signature_error", "revoked_jwt"},
		{"refused", func(w http.ResponseWriter) { WriteError(w, nil, http.StatusForbidden, "denied", "no") }, "refused", "denied"},
		{"rate limited", func(w http.ResponseWriter) { WriteError(w, nil, http.StatusTooManyRequests, "rate_limited", "") }, "rate_limited", "rate_limited"},
		{"error", func(w http.ResponseWriter) { WriteError(w, nil, http.StatusInternalServerError, "server_error", "") }, "error", "server_error"},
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
