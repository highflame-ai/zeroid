package agentprovider

import "testing"

func TestParseBootstrapRequest(t *testing.T) {
	for body, want := range map[string]string{
		`{"evidence": ["tok"]}`:                       "tok",
		`{"attestation": "tok"}`:                      "tok", // aauth-go's member
		`{"evidence": ["tok"], "nonce": "n", "x": 1}`: "tok",
	} {
		req, err := parseBootstrapRequest([]byte(body))
		if err != nil || req.evidence != want {
			t.Errorf("%s: got %q, %v", body, req.evidence, err)
		}
	}
	req, _ := parseBootstrapRequest([]byte(`{"evidence": ["tok"], "nonce": "n", "x": 1}`))
	if len(req.extra) != 2 || string(req.extra["nonce"]) != `"n"` || string(req.extra["x"]) != "1" {
		t.Errorf("unknown members are kept as sent, got %v", req.extra)
	}
	for _, body := range []string{
		`{}`, `null`, `[]`, `{"evidence": []}`, `{"evidence": [""]}`, `{"attestation": ""}`,
		`{"evidence": ["a", "b"]}`, `{"evidence": ["a"], "attestation": "b"}`,
		`{"evidence": "tok"}`, `{"evidence": [{"token": "tok"}]}`, `{"attestation": 1}`,
	} {
		if _, err := parseBootstrapRequest([]byte(body)); err == nil {
			t.Errorf("%s: accepted", body)
		}
	}
}
