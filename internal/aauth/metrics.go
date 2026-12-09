package aauth

import (
	"bytes"
	"encoding/json/v2"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/highflame-ai/zeroid/internal/telemetry"
)

// Observed counts every response of an AAuth endpoint in zeroid.aauth.requests, by outcome and error code, read off the response
// itself so no handler path can be missed.
func Observed(endpoint string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Every AAuth response is a few KB at most: a token, a pending
		// status or an error body.
		var body bytes.Buffer
		ww := middleware.NewWrapResponseWriter(w, r.ProtoMajor)
		ww.Tee(&body)
		h(ww, r)
		outcome, code := classify(ww.Status(), ww.Header(), body.Bytes())
		telemetry.AAuthRequests.Add(r.Context(), 1, metric.WithAttributes(
			attribute.String("endpoint", endpoint),
			attribute.String("outcome", outcome),
			attribute.String("code", code),
		))
	}
}

func classify(status int, header http.Header, body []byte) (outcome, code string) {
	switch status {
	case 0, http.StatusOK:
		return "issued", ""
	case http.StatusAccepted:
		return "pending", ""
	case http.StatusUnauthorized:
		// Signature-Error: error=<code>[, ...]
		v := header.Get(HeaderSignatureError)
		if _, after, ok := strings.Cut(v, "error="); ok {
			code, _, _ = strings.Cut(after, ",")
		}
		return "signature_error", strings.TrimSpace(code)
	}
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(body, &e)
	switch {
	case status == http.StatusTooManyRequests:
		return "rate_limited", e.Error
	case status >= 500:
		return "error", e.Error
	}
	return "refused", e.Error
}
