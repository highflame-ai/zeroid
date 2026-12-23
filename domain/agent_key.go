package domain

import "crypto/rsa"

// The RSA keys an agent may use, for its registered key and in AAuth. The
// upper bound keeps a caller's key from making every verification slow.
const (
	MinAgentRSAKeyBits = 3072
	MaxAgentRSAKeyBits = 8192
)

// AgentRSAKeySizeOK reports whether pub is within those bounds.
func AgentRSAKeySizeOK(pub *rsa.PublicKey) bool {
	bits := pub.N.BitLen()
	return bits >= MinAgentRSAKeyBits && bits <= MaxAgentRSAKeyBits
}
