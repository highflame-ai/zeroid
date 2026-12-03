package agentprovider

import (
	"crypto"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// AgentTokenType is the agent token's JWT typ (protocol draft, "Agent Token").
const AgentTokenType = aauth.AgentTokenType

// AgentProviderMetadataDWK is the Agent Provider's well-known metadata
// document: the dwk of every agent token and the name under /.well-known/.
// The protocol fixes it, and verifiers (aauth-go among them) refuse an agent
// token with any other dwk, so it changes only if the protocol renames it.
const AgentProviderMetadataDWK = aauth.AgentMetadataDWK

// signingKey is the Agent Provider's key (aauth.SigningKey). It signs agent
// tokens and the Agent Provider's own requests, and is published only at
// /ap/jwks.json.
type signingKey struct{ *aauth.SigningKey }

// tokenExtras are an agent token's optional claims.
type tokenExtras struct {
	PS          string // ps
	ParentAgent string // parent_agent
}

// sign returns the signed agent token: typ aa-agent+jwt, alg Ed25519, the
// common claims (iss, dwk, jti, iat, exp, cnf), sub, the agent identifier,
// and the optional ps and parent_agent.
func (k *signingKey) sign(issuer, sub string, cnf aauth.JWK, jti string, iat, exp time.Time, extra tokenExtras) (string, error) {
	claims := map[string]any{
		jwt.IssuerKey:     issuer,
		"dwk":             AgentProviderMetadataDWK,
		jwt.SubjectKey:    sub,
		jwt.JwtIDKey:      jti,
		jwt.IssuedAtKey:   iat,
		jwt.ExpirationKey: exp,
		"cnf":             map[string]any{"jwk": cnf.PublicJWK()},
	}
	if extra.PS != "" {
		claims["ps"] = extra.PS
	}
	if extra.ParentAgent != "" {
		claims["parent_agent"] = extra.ParentAgent
	}
	return k.SignJWT(AgentTokenType, claims)
}

// verify parses an agent token this Agent Provider issued (see
// aauth.VerifyAgentToken), signed with a key it publishes.
func (k *signingKey) verify(raw, issuer string, now time.Time) (*aauth.AgentClaims, error) {
	return aauth.VerifyAgentToken(raw, issuer, func(kid string) (crypto.PublicKey, error) {
		if pub, ok := k.PublicKeyFor(kid); ok {
			return pub, nil
		}
		return nil, nil
	}, now)
}
