package agentprovider

import (
	"bytes"
	"encoding/json"
	"net/http"
	"strings"

	"github.com/go-chi/chi/v5/middleware"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/telemetry"
)

// observed counts every response of an Agent Provider endpoint in
// zeroid.aauth.requests, by outcome and error code, read off the response
// itself so no handler path can be missed.
func observed(endpoint string, h http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		// Every Agent Provider response is a few KB at most: a token or an
		// error body.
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
	case http.StatusUnauthorized:
		// Signature-Error: error=<code>[, ...]
		v := header.Get(aauth.HeaderSignatureError)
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
