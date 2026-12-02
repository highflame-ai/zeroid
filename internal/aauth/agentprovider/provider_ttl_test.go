package agentprovider

import (
	"strings"
	"testing"
	"time"
)

// TestNewCapsAgentTokenTTL: an embedder that skips config validation still
// cannot issue agent tokens past the protocol's 24 hours.
func TestNewCapsAgentTokenTTL(t *testing.T) {
	_, err := New(Config{Issuer: "https://ap.example", AgentTokenTTL: MaxAgentTokenTTL + time.Second}, Deps{})
	if err == nil || !strings.Contains(err.Error(), "over the protocol's") {
		t.Fatalf("want the lifetime refused, got %v", err)
	}
}
