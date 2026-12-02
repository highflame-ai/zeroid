package aauth

import (
	"errors"
	"time"
)

// ErrAgentTokenExpired is the error for an agent token past its exp.
var ErrAgentTokenExpired = errors.New("expired")

// AgentClaims are the verified claims of an agent token.
type AgentClaims struct {
	Subject   string
	JTI       string
	ExpiresAt time.Time
	Cnf       JWK
	// PS is the agent's person server (the ps claim), if it has one.
	PS string
	// ParentAgent, set only on a sub-agent token, is its parent's agent
	// identifier: the authoritative marker of a sub-agent.
	ParentAgent string
}
