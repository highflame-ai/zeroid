package domain

import "testing"

// TestValidateServerIdentifier: AAuth 1.0 "Server Identifiers".
func TestValidateServerIdentifier(t *testing.T) {
	for s, ok := range map[string]bool{
		"https://agent.example":        true,
		"https://xn--nxasmq6b.example": true,
		"http://agent.example":         false,
		"https://Agent.Example":        false,
		"https://agent.example:8443":   false,
		"https://agent.example/v1":     false,
		"https://agent.example/":       false,
		"https://bücher.example":       false, // an IDN in its A-label form only
	} {
		if _, err := ValidateServerIdentifier(s); (err == nil) != ok {
			t.Errorf("%s: err=%v, want ok=%v", s, err, ok)
		}
	}
}
