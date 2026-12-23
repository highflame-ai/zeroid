package aauth

import (
	"crypto"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	zdomain "github.com/highflame-ai/zeroid/domain"
)

// AgentTokenType is the agent token's JWT typ (protocol draft, "Agent Token").
const AgentTokenType = "aa-agent+jwt"

// AgentMetadataDWK is an Agent Provider's well-known metadata document: the
// dwk of every agent token. The protocol fixes it, and verifiers (aauth-go
// among them) refuse an agent token with any other dwk.
const AgentMetadataDWK = "aauth-agent.json"

// PersonMetadataDWK is a Person Server's well-known metadata document: the
// dwk of the person and auth tokens it issues.
const PersonMetadataDWK = "aauth-person.json"

// MaxAgentTokenLifetime is the longest agent token the protocol allows
// (protocol draft, "Agent Token": it SHOULD NOT exceed 24 hours).
const MaxAgentTokenLifetime = 24 * time.Hour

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

// VerifyAgentToken parses an agent token issued by issuer and signed with
// the key keyFor returns for its kid (nil for a kid it doesn't know; an
// error, answered as ErrUnavailable, when it can't tell) (protocol draft, "Agent Token", and the
// common JWT rules), as aauth-go verifies one: typ, a single signature
// under one of SupportedAlgs that fits the key, iss, dwk, iat and exp no more than MaxAgentTokenLifetime apart,
// an unexpired exp (no skew allowance), jti, a sub that is an agent
// identifier on the issuer's host (a provider names only its own agents),
// and cnf.jwk. ps and parent_agent are read when present.
func VerifyAgentToken(raw, issuer string, keyFor func(kid string) (crypto.PublicKey, error), now time.Time) (*AgentClaims, error) {
	tok, err := ParseJWT(raw, AgentTokenType, keyFor)
	if errors.Is(err, ErrUnknownKey) {
		return nil, errors.New("not signed by a key the Agent Provider publishes")
	}
	if err != nil {
		return nil, err
	}
	if iss, _ := tok.Issuer(); iss != issuer {
		return nil, fmt.Errorf("iss is %q, not the Agent Provider %q", iss, issuer)
	}
	if dwk, _ := tok.Field("dwk"); dwk != AgentMetadataDWK {
		return nil, errors.New("dwk is not " + AgentMetadataDWK)
	}
	exp, ok := tok.Expiration()
	if !ok {
		return nil, errors.New("no exp")
	}
	iat, ok := tok.IssuedAt()
	if !ok || exp.Sub(iat) > MaxAgentTokenLifetime {
		return nil, fmt.Errorf("no iat, or a lifetime over %s", MaxAgentTokenLifetime)
	}
	if !now.Before(exp) {
		return nil, ErrAgentTokenExpired
	}
	sub, _ := tok.Subject()
	jti, _ := tok.JwtID()
	if jti == "" {
		return nil, errors.New("no jti")
	}
	// Compared exactly: agent and server identifiers are case-sensitive.
	u, _ := url.Parse(issuer)
	if !ValidAgentIdentifier(sub) || u == nil || agentDomain(sub) != u.Hostname() {
		return nil, fmt.Errorf("sub %q is not an agent identifier of %s", sub, issuer)
	}
	key, err := CnfJWK(tok)
	if err != nil {
		return nil, err
	}
	out := &AgentClaims{Subject: sub, JTI: jti, ExpiresAt: exp, Cnf: key}
	// AAuth 1.0 "Agent Token Verification", steps 2 and 3.
	if v, ok := tok.Field("ps"); ok {
		if out.PS, ok = v.(string); !ok {
			return nil, errors.New("ps is not a string")
		}
		if _, err := zdomain.ValidateServerIdentifier(out.PS); err != nil {
			return nil, fmt.Errorf("ps is not a server identifier: %w", err)
		}
	}
	if v, ok := tok.Field("parent_agent"); ok {
		if out.ParentAgent, ok = v.(string); !ok || !ValidAgentIdentifier(out.ParentAgent) {
			return nil, errors.New("parent_agent is not an agent identifier")
		}
	}
	return out, nil
}

// ValidAgentIdentifier reports whether s is an agent identifier (AAuth 1.0
// "Agent Identifiers"): aauth:local@domain, the local part 1 to 255 ASCII
// letters, digits and "-_+.", the domain a server identifier's host.
func ValidAgentIdentifier(s string) bool {
	rest, ok := strings.CutPrefix(s, "aauth:")
	if !ok {
		return false
	}
	local, domain, ok := strings.Cut(rest, "@")
	if !ok || local == "" || len(local) > 255 || domain == "" {
		return false
	}
	for _, c := range local {
		switch {
		case 'a' <= c && c <= 'z', 'A' <= c && c <= 'Z', '0' <= c && c <= '9', strings.ContainsRune("-_+.", c):
		default:
			return false
		}
	}
	_, err := zdomain.ValidateServerIdentifier("https://" + domain)
	return err == nil
}

// agentDomain is the domain of agent identifier id.
func agentDomain(id string) string {
	_, domain, _ := strings.Cut(id, "@")
	return domain
}

// UnverifiedIssuerSubject is the iss and sub of a compact JWT, read without
// verifying it: only to choose which keys verify it.
func UnverifiedIssuerSubject(raw string) (iss, sub string) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", ""
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", ""
	}
	var c struct {
		Iss string `json:"iss"`
		Sub string `json:"sub"`
	}
	_ = json.Unmarshal(payload, &c)
	return c.Iss, c.Sub
}
