package aauth

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
)

// AgentTokenType is the agent token's JWT typ (protocol draft, "Agent Token").
const AgentTokenType = "aa-agent+jwt"

// AgentMetadataDWK is an Agent Provider's well-known metadata document: the
// dwk of every agent token. The protocol fixes it, and verifiers (aauth-go
// among them) refuse an agent token with any other dwk.
const AgentMetadataDWK = "aauth-agent.json"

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
// the key keyFor returns for its kid (protocol draft, "Agent Token", and the
// common JWT rules), as aauth-go verifies one: typ, a single Ed25519
// signature, iss, dwk, iat and exp no more than MaxAgentTokenLifetime apart,
// an unexpired exp (no skew allowance), jti, a sub that is an agent
// identifier on the issuer's host (a provider names only its own agents),
// and cnf.jwk. ps and parent_agent are read when present.
func VerifyAgentToken(raw, issuer string, keyFor func(kid string) (ed25519.PublicKey, bool), now time.Time) (*AgentClaims, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("not a single-signature JWS")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := hdr.Type(); typ != AgentTokenType {
		return nil, fmt.Errorf("typ is %q, not %s", typ, AgentTokenType)
	}
	kid, _ := hdr.KeyID()
	pub, ok := keyFor(kid)
	if !ok {
		return nil, errors.New("not signed by a key the Agent Provider publishes")
	}
	tok, err := jwt.Parse([]byte(raw), jwt.WithKey(jwa.EdDSAEd25519(), pub), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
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
	u, _ := url.Parse(issuer)
	local, domain, ok := strings.Cut(strings.TrimPrefix(sub, "aauth:"), "@")
	if !strings.HasPrefix(sub, "aauth:") || !ok || local == "" || u == nil || !strings.EqualFold(domain, u.Hostname()) {
		return nil, fmt.Errorf("sub %q is not an agent identifier of %s", sub, issuer)
	}
	cnf, ok := tok.Field("cnf")
	cnfMap, isMap := cnf.(map[string]any)
	if !ok || !isMap {
		return nil, errors.New("no cnf")
	}
	b, err := json.Marshal(cnfMap["jwk"])
	if err != nil {
		return nil, errors.New("cnf.jwk unreadable")
	}
	var key JWK
	if err := json.Unmarshal(b, &key); err != nil || key.Absent() {
		return nil, errors.New("no cnf.jwk")
	}
	out := &AgentClaims{Subject: sub, JTI: jti, ExpiresAt: exp, Cnf: key}
	if v, ok := tok.Field("ps"); ok {
		if out.PS, ok = v.(string); !ok {
			return nil, errors.New("ps is not a string")
		}
	}
	if v, ok := tok.Field("parent_agent"); ok {
		if out.ParentAgent, ok = v.(string); !ok || !strings.HasPrefix(out.ParentAgent, "aauth:") {
			return nil, errors.New("parent_agent is not an agent identifier")
		}
	}
	return out, nil
}

// UnverifiedIssuer is the iss of a compact JWT, read without verifying it:
// only to choose which keys verify it. "" when it has none.
func UnverifiedIssuer(raw string) string {
	iss, _ := UnverifiedIssuerSubject(raw)
	return iss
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
