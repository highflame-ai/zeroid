package aauth

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	chimiddleware "github.com/go-chi/chi/v5/middleware"
)

func TestErrorResponsesCarryTraceID(t *testing.T) {
	decode := func(t *testing.T, rec *httptest.ResponseRecorder) map[string]any {
		t.Helper()
		var body map[string]any
		if err := json.Unmarshal(rec.Body.Bytes(), &body); err != nil {
			t.Fatalf("body: %v", err)
		}
		return body
	}

	t.Run("the request's id", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/ps/person", nil)
		r = r.WithContext(context.WithValue(r.Context(), chimiddleware.RequestIDKey, "host/abc-000001"))
		rec := httptest.NewRecorder()
		WriteError(rec, r, http.StatusForbidden, "denied", "no")
		body := decode(t, rec)
		if body["error_trace_id"] != "host/abc-000001" || body["error"] != "denied" || body["detail"] != "no" {
			t.Fatalf("body = %v", body)
		}
	})

	t.Run("a fresh one when the request has none", func(t *testing.T) {
		rec := httptest.NewRecorder()
		WriteServerError(rec, httptest.NewRequest(http.MethodGet, "/", nil), "reading", errors.New("db down"))
		body := decode(t, rec)
		id, _ := body["error_trace_id"].(string)
		if rec.Code != http.StatusInternalServerError || len(id) != 32 || body["error"] != "server_error" {
			t.Fatalf("status %d, body = %v", rec.Code, body)
		}
		if _, sent := body["detail"]; sent {
			t.Fatalf("the cause is never sent: %v", body)
		}
	})
}
