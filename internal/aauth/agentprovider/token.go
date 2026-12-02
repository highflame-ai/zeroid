package agentprovider

import (
	"crypto/ed25519"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// AgentTokenType is the agent token's JWT typ (protocol draft, "Agent Token").
const AgentTokenType = "aa-agent+jwt"

// AgentProviderMetadataDWK is the Agent Provider's well-known metadata
// document: the dwk of every agent token and the name under /.well-known/.
// The protocol fixes it, and verifiers (aauth-go among them) refuse an agent
// token with any other dwk, so it changes only if the protocol renames it.
const AgentProviderMetadataDWK = "aauth-agent.json"

// signingKey is the Agent Provider's Ed25519 key. It signs agent tokens and
// the Agent Provider's own requests, and is published only at /ap/jwks.json.
// retired are earlier keys, published and accepted until the tokens they
// signed have expired, so a key can be replaced without invalidating every
// outstanding agent token at once.
type signingKey struct {
	priv    ed25519.PrivateKey
	jwk     aauth.JWK   // public, with kid, use and alg
	retired []aauth.JWK // public, with kid, use and alg
}

// loadSigningKey reads a PKCS#8 PEM Ed25519 private key. kid defaults to the
// key's RFC 7638 thumbprint.
func loadSigningKey(path, kid string) (*signingKey, error) {
	priv, _, err := readEd25519PEM(path, "the AAuth signing key", false)
	if err != nil {
		return nil, err
	}
	jwk, err := publishedJWK(priv.Public().(ed25519.PublicKey), kid)
	if err != nil {
		return nil, err
	}
	return &signingKey{priv: priv, jwk: jwk}, nil
}

// addRetired publishes and accepts a retired signing key: a PEM file holding
// its PKCS#8 private key or its PKIX public key (only the public half is
// kept). kid defaults to its RFC 7638 thumbprint, and must be the kid the
// key signed with.
func (k *signingKey) addRetired(path, kid string) error {
	_, pub, err := readEd25519PEM(path, "the retired AAuth signing key "+path, true)
	if err != nil {
		return err
	}
	jwk, err := publishedJWK(pub, kid)
	if err != nil {
		return err
	}
	jkt, err := jwk.Thumbprint()
	if err != nil {
		return err
	}
	for _, have := range k.published() {
		if hj, _ := have.Thumbprint(); have.Kid() == jwk.Kid() || hj == jkt {
			return fmt.Errorf("the retired AAuth signing key %s repeats a published key or kid %q", path, jwk.Kid())
		}
	}
	k.retired = append(k.retired, jwk)
	return nil
}

// readEd25519PEM reads an Ed25519 key from a PEM file: a PKCS#8 private key,
// or with allowPublic a PKIX public key (priv is then nil). what names the
// key in errors.
func readEd25519PEM(path, what string, allowPublic bool) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, nil, fmt.Errorf("reading %s: %w", what, err)
	}
	block, _ := pem.Decode(raw)
	if block == nil {
		return nil, nil, fmt.Errorf("%s is not PEM", what)
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil && allowPublic {
		if pub, perr := x509.ParsePKIXPublicKey(block.Bytes); perr == nil {
			parsed, err = pub, nil
		}
	}
	if err != nil {
		return nil, nil, fmt.Errorf("parsing %s: %w", what, err)
	}
	switch key := parsed.(type) {
	case ed25519.PrivateKey:
		return key, key.Public().(ed25519.PublicKey), nil
	case ed25519.PublicKey:
		return nil, key, nil
	}
	return nil, nil, fmt.Errorf("%s is %T, not Ed25519", what, parsed)
}

func publishedJWK(pub ed25519.PublicKey, kid string) (aauth.JWK, error) {
	jwk := aauth.Ed25519JWK(pub)
	if kid == "" {
		var err error
		if kid, err = jwk.Thumbprint(); err != nil {
			return aauth.JWK{}, err
		}
	}
	return jwk.WithID(kid, "sig"), nil
}

// jwks is the document served at /ap/jwks.json: the current key, then the
// retired ones. Every key carries alg, as the profile requires of a JWKS
// AAuth reads.
func (k *signingKey) jwks() map[string]any {
	return map[string]any{"keys": k.published()}
}

// published is the current key, then the retired ones.
func (k *signingKey) published() []aauth.JWK { return append([]aauth.JWK{k.jwk}, k.retired...) }

// publicKeyFor returns the published key a token's kid names.
func (k *signingKey) publicKeyFor(kid string) (ed25519.PublicKey, bool) {
	for _, j := range k.published() {
		if j.Kid() == kid {
			pub, err := j.PublicKey()
			if err != nil {
				return nil, false
			}
			return pub.(ed25519.PublicKey), true
		}
	}
	return nil, false
}

// errAgentTokenExpired is verify's error for an agent token past its exp.
var errAgentTokenExpired = errors.New("expired")

// agentClaims are the claims of an agent token ZeroID issues.
type agentClaims struct {
	Subject   string
	JTI       string
	ExpiresAt time.Time
	Cnf       aauth.JWK
	// PS is the agent's person server (the ps claim), if it has one.
	PS string
	// ParentAgent, set only on a sub-agent token, is its parent's agent
	// identifier: the authoritative marker of a sub-agent.
	ParentAgent string
}

// tokenExtras are an agent token's optional claims.
type tokenExtras struct {
	PS          string // ps
	ParentAgent string // parent_agent
}

// sign returns the signed agent token: typ aa-agent+jwt, alg Ed25519, the
// common claims (iss, dwk, jti, iat, exp, cnf), sub, the agent identifier,
// and the optional ps and parent_agent.
func (k *signingKey) sign(issuer, sub string, cnf aauth.JWK, jti string, iat, exp time.Time, extra tokenExtras) (string, error) {
	tok := jwt.New()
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
	for name, v := range claims {
		if err := tok.Set(name, v); err != nil {
			return "", fmt.Errorf("agent token claim %s: %w", name, err)
		}
	}
	hdrs := jws.NewHeaders()
	_ = hdrs.Set(jws.KeyIDKey, k.jwk.Kid())
	_ = hdrs.Set(jws.TypeKey, AgentTokenType)
	signed, err := jwt.Sign(tok, jwt.WithKey(jwa.EdDSAEd25519(), k.priv, jws.WithProtectedHeaders(hdrs)))
	if err != nil {
		return "", fmt.Errorf("signing the agent token: %w", err)
	}
	return string(signed), nil
}

// verify parses an agent token this Agent Provider issued: its signature
// under this key, typ, iss, dwk, an unexpired exp (no skew allowance, per the
// common JWT verification), sub and cnf.jwk.
func (k *signingKey) verify(raw, issuer string, now time.Time) (*agentClaims, error) {
	msg, err := jws.Parse([]byte(raw))
	if err != nil || len(msg.Signatures()) != 1 {
		return nil, errors.New("not a single-signature JWS")
	}
	hdr := msg.Signatures()[0].ProtectedHeaders()
	if typ, _ := hdr.Type(); typ != AgentTokenType {
		return nil, fmt.Errorf("typ is %q, not %s", typ, AgentTokenType)
	}
	kid, _ := hdr.KeyID()
	pub, ok := k.publicKeyFor(kid)
	if !ok {
		return nil, errors.New("not signed by a key this Agent Provider publishes")
	}
	tok, err := jwt.Parse([]byte(raw), jwt.WithKey(jwa.EdDSAEd25519(), pub), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	if iss, _ := tok.Issuer(); iss != issuer {
		return nil, fmt.Errorf("iss is %q, not this Agent Provider", iss)
	}
	if dwk, _ := tok.Field("dwk"); dwk != AgentProviderMetadataDWK {
		return nil, errors.New("dwk is not " + AgentProviderMetadataDWK)
	}
	exp, ok := tok.Expiration()
	if !ok {
		return nil, errors.New("no exp")
	}
	if !now.Before(exp) {
		return nil, errAgentTokenExpired
	}
	sub, _ := tok.Subject()
	jti, _ := tok.JwtID()
	if !strings.HasPrefix(sub, "aauth:") || jti == "" {
		return nil, errors.New("no agent identifier or jti")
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
	var key aauth.JWK
	if err := json.Unmarshal(b, &key); err != nil || key.Absent() {
		return nil, errors.New("no cnf.jwk")
	}
	out := &agentClaims{Subject: sub, JTI: jti, ExpiresAt: exp, Cnf: key}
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
