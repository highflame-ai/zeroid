package aauth

import (
	"context"
	"encoding/json/v2"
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
		if err := json.UnmarshalRead(rec.Body, &body); err != nil {
			t.Fatalf("body: %v", err)
		}
		return body
	}

	t.Run("a fresh id, never the request's, which a caller can set", func(t *testing.T) {
		r := httptest.NewRequest(http.MethodGet, "/ps/person", nil)
		r = r.WithContext(context.WithValue(r.Context(), chimiddleware.RequestIDKey, "caller-chosen"))
		rec := httptest.NewRecorder()
		WriteError(rec, r, http.StatusForbidden, "denied", "no")
		body := decode(t, rec)
		id, _ := body["error_trace_id"].(string)
		if len(id) != 32 || id == "caller-chosen" || body["error"] != "denied" || body["detail"] != "no" {
			t.Fatalf("body = %v", body)
		}
		again := httptest.NewRecorder()
		WriteError(again, r, http.StatusForbidden, "denied", "no")
		if decode(t, again)["error_trace_id"] == id {
			t.Fatal("two errors, one id")
		}
	})

	t.Run("a server error: the id, never the cause", func(t *testing.T) {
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
