package aauth

import (
	"encoding/json"
	"net/http"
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
func WriteError(w http.ResponseWriter, status int, code, detail string) {
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	body := map[string]any{"error": code}
	if detail != "" {
		body["detail"] = detail
	}
	_ = json.NewEncoder(w).Encode(body)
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
