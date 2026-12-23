package integration_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"database/sql"
	"encoding/json"
	"fmt"
	"io/fs"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/internal/aauth"
)

// testResource is an AAuth resource that issues resource tokens: its
// aauth-resource.json and keys over TLS at its own host, signed with ES256.
type testResource struct {
	url string
	key *aauth.SigningKey

	mu     sync.Mutex
	extra  *aauth.SigningKey // served beside the first key once set
	onJWKS func()            // run before the keys are served
	others []map[string]any  // further keys served as they are
}

// rotate signs this resource's next tokens with a new key, published only
// from now on, and runs hook when ZeroID fetches the keys to find it.
func (r *testResource) rotate(t *testing.T, hook func()) {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	r.rotateTo(t, priv, hook)
}

// rotateTo is rotate to the key priv.
func (r *testResource) rotateTo(t *testing.T, priv crypto.Signer, hook func()) {
	t.Helper()
	next, err := aauth.NewSigningKey(priv, uid("res"))
	require.NoError(t, err)
	r.mu.Lock()
	r.extra, r.onJWKS = next, hook
	r.mu.Unlock()
	r.key = next
}

func newTestResource(t *testing.T) *testResource {
	t.Helper()
	host := uid("api") + ".example"
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	key, err := aauth.NewSigningKey(priv, "res-1")
	require.NoError(t, err)
	r := &testResource{url: "https://" + host, key: key}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		switch req.URL.Path {
		case "/.well-known/aauth-resource.json":
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": r.url, "jwks_uri": r.url + "/jwks"})
		case "/jwks":
			r.mu.Lock()
			extra, hook, others := r.extra, r.onJWKS, r.others
			r.mu.Unlock()
			if hook != nil {
				hook()
			}
			var keys []any
			for _, k := range key.JWKS()["keys"].([]aauth.JWK) {
				keys = append(keys, k)
			}
			if extra != nil {
				keys = append(keys, extra.JWK)
			}
			for _, o := range others {
				keys = append(keys, o)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"keys": keys})
		default:
			http.NotFound(w, req)
		}
	}))
	t.Cleanup(srv.Close)
	aauthDialOverrides.Store(host+":443", srv.Listener.Addr().String())
	t.Cleanup(func() { aauthDialOverrides.Delete(host + ":443") })
	return r
}

// token is a resource token asking for scope, for the agent k that
// presented presented (a person or auth token), as aauth-go's
// IssueResourceToken builds one; edit changes its claims.
func (r *testResource) token(t *testing.T, k agentKey, presented, scope string, edit ...func(map[string]any)) string {
	t.Helper()
	pc := decodeJWTPayload(t, presented)
	now := time.Now()
	c := map[string]any{
		"iss": r.url, "dwk": "aauth-resource.json", "aud": []string{federationIssuer}, "ps": federationIssuer,
		"sub": pc["sub"], "presented_jti": pc["jti"], "agent_jkt": k.thumbprint(),
		"jti": uid("rt"), "iat": now, "exp": now.Add(5 * time.Minute),
	}
	if scope != "" {
		c["scope"] = scope
	}
	for _, e := range edit {
		e(c)
	}
	tok, err := r.key.SignJWT("aa-resource+jwt", c)
	require.NoError(t, err)
	return tok
}

// approvedPersonToken gets the agent a person token for resource, its
// person approving unless the approval is remembered.
func (p *psFed) approvedPersonToken(t *testing.T, k agentKey, token, resource string) string {
	t.Helper()
	res := p.personToken(t, k, token, resource)
	if res.status != http.StatusOK {
		res = p.decideAndPoll(t, k, token, res, true)
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
	}
	return res.body["person_token"].(string)
}

// authToken asks POST /ps/token.
func (p *psFed) authToken(t *testing.T, k agentKey, token, resourceToken, presented string) apResponse {
	t.Helper()
	body := fmt.Sprintf(`{"resource_token":%q,"presented_token":%q}`, resourceToken, presented)
	return p.psPost(t, k, "/ps/token", token, aauthHost, body)
}

// decideAndPoll answers the request res is waiting on as the agent's
// person and returns the poll that follows.
func (p *psFed) decideAndPoll(t *testing.T, k agentKey, token string, res apResponse, approve bool) apResponse {
	t.Helper()
	id := pendingID(t, res)
	status, body := p.decide(t, id, psOwner, approve, p.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)
	return p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
}

// TestAAuthPersonServerAuthTokens: three-party auth tokens (protocol draft,
// "Auth Token"). A resource asks the agent for an auth token with a
// resource token; the agent's person approves the scope; the token carries
// that scope, the resource token's sub, and the agent's key, and hangs from
// the person token behind the token the agent presented.
func TestAAuthPersonServerAuthTokens(t *testing.T) {
	p, _ := newPSFed(t)
	res := newTestResource(t)
	k, token := p.enroll(t)
	pt := p.approvedPersonToken(t, k, token, res.url)

	var auth string
	t.Run("the person approves the scope, and the agent gets an auth token", func(t *testing.T) {
		first := p.authToken(t, k, token, res.token(t, k, pt, "write read write"), pt)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		id := pendingID(t, first)
		pr, ok := p.prompted(t, id)
		require.True(t, ok)
		assert.Equal(t, "auth", pr.Kind)
		assert.Equal(t, "read write", pr.Scope, "one spelling per scope set")
		assert.Equal(t, res.url, pr.Resource)
		status, view := p.f.call(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, "auth", view["kind"])
		assert.Equal(t, "read write", view["scope"])

		got := p.decideAndPoll(t, k, token, first, true)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		auth = got.body["auth_token"].(string)
		assert.Equal(t, "aa-auth+jwt", decodeJWTHeader(t, auth)["typ"])
		c := decodeJWTPayload(t, auth)
		ptc := decodeJWTPayload(t, pt)
		assert.Equal(t, federationIssuer, c["iss"])
		assert.Equal(t, federationIssuer, c["ps"])
		assert.Equal(t, "aauth-person.json", c["dwk"])
		assert.Equal(t, []any{res.url}, c["aud"])
		assert.Equal(t, ptc["sub"], c["sub"], "the resource token's sub, the person's at that resource")
		assert.Equal(t, "read write", c["scope"])
		assert.Equal(t, k.x, c["cnf"].(map[string]any)["jwk"].(map[string]any)["x"])
		assert.LessOrEqual(t, c["exp"].(float64), ptc["exp"].(float64), "never past the presented token")

		row := p.credential(t, c["jti"].(string))
		assert.Equal(t, "aauth_auth", row["grant_type"])
		// Each token's jti, aud and exp are recorded (AAuth 1.0, "Person
		// Token": Retention).
		assert.Equal(t, []any{res.url}, row["audience"])
		assert.Equal(t, []any{res.url}, p.credential(t, ptc["jti"].(string))["audience"], "the person token's aud")
		assert.Equal(t, ptc["jti"], row["parent_jti"], "it hangs from the person token it was asked with")
	})

	t.Run("a scope the approval covers issues at once", func(t *testing.T) {
		before := p.promptCount()
		got := p.authToken(t, k, token, res.token(t, k, pt, "read"), pt)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		assert.Equal(t, "read", decodeJWTPayload(t, got.body["auth_token"].(string))["scope"])
		assert.Equal(t, before, p.promptCount(), "no one is asked")
	})

	t.Run("step up: a wider scope asks again, presenting the auth token", func(t *testing.T) {
		require.NotEmpty(t, auth)
		first := p.authToken(t, k, token, res.token(t, k, auth, "admin"), auth)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		got := p.decideAndPoll(t, k, token, first, true)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		c := decodeJWTPayload(t, got.body["auth_token"].(string))
		assert.Equal(t, "admin", c["scope"], "only what the person approved")
		assert.Equal(t, decodeJWTPayload(t, pt)["jti"], p.credential(t, c["jti"].(string))["parent_jti"],
			"a step-up hangs from the person token, so the chain never deepens")
	})

	t.Run("a denial refuses the scope at once, whatever the policy pre-approves", func(t *testing.T) {
		first := p.authToken(t, k, token, res.token(t, k, pt, "delete"), pt)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		got := p.decideAndPoll(t, k, token, first, false)
		assert.Equal(t, http.StatusForbidden, got.status)
		assert.Equal(t, "denied", got.body["error"])

		status, body := p.f.call(t, http.MethodPatch, "/credential-policies/"+p.policy,
			map[string]any{"aauth_preapproved_scopes": []string{"delete", "export"}}, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		again := p.authToken(t, k, token, res.token(t, k, pt, "delete"), pt)
		assert.Equal(t, http.StatusForbidden, again.status, "body=%v", again.body)
		assert.Equal(t, "denied", again.body["error"])
	})

	t.Run("a scope the policy pre-approves issues with no prompt", func(t *testing.T) {
		before := p.promptCount()
		got := p.authToken(t, k, token, res.token(t, k, pt, "export"), pt)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		assert.Equal(t, before, p.promptCount())
		// Beyond the list, the person is asked.
		asks := p.authToken(t, k, token, res.token(t, k, pt, "export import"), pt)
		assert.Equal(t, http.StatusAccepted, asks.status, "body=%v", asks.body)
	})

	t.Run("the person denying the agent at the resource refuses its auth tokens there, even pre-approved", func(t *testing.T) {
		res5 := newTestResource(t)
		pt5 := p.approvedPersonToken(t, k, token, res5.url)
		// The approval lapses (a short aauth_consent_ttl_seconds), the agent
		// asks again, and this time the person says no. pt5 still lives.
		_, err := testDB.NewRaw(`UPDATE aauth_ps_consents SET expires_at = now() - interval '1 second'
			WHERE resource = ? AND kind = 'person'`, res5.url).Exec(context.Background())
		require.NoError(t, err)
		denied := p.decideAndPoll(t, k, token, p.personToken(t, k, token, res5.url), false)
		require.Equal(t, http.StatusForbidden, denied.status, "body=%v", denied.body)

		before := p.promptCount()
		got := p.authToken(t, k, token, res5.token(t, k, pt5, "export"), pt5)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "denied", got.body["error"])
		assert.Equal(t, before, p.promptCount(), "nobody was asked")
	})

	t.Run("refused before anything else: a resource the policy no longer lists, even a pre-approved scope", func(t *testing.T) {
		p.setAllowedResources(t, "https://"+uid("elsewhere")+".example")
		defer p.setAllowedResources(t)
		before := p.promptCount()
		got := p.authToken(t, k, token, res.token(t, k, pt, "export"), pt)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "denied", got.body["error"])
		assert.Equal(t, before, p.promptCount(), "nobody was asked")
	})

	t.Run("an approved request whose presented token was revoked meanwhile is answered once", func(t *testing.T) {
		res4 := newTestResource(t)
		pt4 := p.approvedPersonToken(t, k, token, res4.url)
		first := p.authToken(t, k, token, res4.token(t, k, pt4, "archive"), pt4)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		p.revokeAgentToken(t, pt4) // by jti: the person token's row
		got := p.decideAndPoll(t, k, token, first, true)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "revoked", got.body["error"], "a poll takes the polling codes")
		again := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, first), token)
		assert.Equal(t, http.StatusGone, again.status, "final: not reopened, %v", again.body)
	})

	t.Run("a step-up whose presented auth token was revoked meanwhile is answered once", func(t *testing.T) {
		got := p.authToken(t, k, token, res.token(t, k, pt, "read"), pt) // remembered: at once
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		stepFrom := got.body["auth_token"].(string)
		first := p.authToken(t, k, token, res.token(t, k, stepFrom, "audit"), stepFrom)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		p.revokeAgentToken(t, stepFrom) // by jti: that auth token's row alone
		polled := p.decideAndPoll(t, k, token, first, true)
		assert.Equal(t, http.StatusForbidden, polled.status, "body=%v", polled.body)
		assert.Equal(t, "revoked", polled.body["error"])
		again := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, first), token)
		assert.Equal(t, http.StatusGone, again.status, "final: not reopened, %v", again.body)
	})

	t.Run("a step-up whose presented auth token is revoked during issuance is not handed out", func(t *testing.T) {
		res5 := newTestResource(t)
		pt5 := p.approvedPersonToken(t, k, token, res5.url)
		read := p.decideAndPoll(t, k, token, p.authToken(t, k, token, res5.token(t, k, pt5, "read"), pt5), true)
		require.Equal(t, http.StatusOK, read.status, "body=%v", read.body)
		stepFrom := read.body["auth_token"].(string)
		write := p.decideAndPoll(t, k, token, p.authToken(t, k, token, res5.token(t, k, pt5, "write"), pt5), true)
		require.Equal(t, http.StatusOK, write.status, "write is remembered: body=%v", write.body)

		// The step-up's resource token names a key ZeroID hasn't fetched, so
		// it fetches the keys after checking the presented token; the
		// presented token is revoked during that fetch.
		var fired atomic.Bool
		jti := decodeJWTPayload(t, stepFrom)["jti"]
		res5.rotate(t, func() {
			if _, err := testDB.NewRaw(`UPDATE issued_credentials SET is_revoked = true WHERE jti = ?`, jti).Exec(context.Background()); err == nil {
				fired.Store(true)
			}
		})
		got := p.authToken(t, k, token, res5.token(t, k, stepFrom, "write"), stepFrom)
		require.True(t, fired.Load(), "the keys were fetched after the presented token was checked")
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "revoked_presented_token", got.body["error"])
		var live int
		require.NoError(t, testDB.NewRaw(`SELECT count(*) FROM issued_credentials WHERE parent_jti = ? AND grant_type = 'aauth_auth' AND NOT is_revoked`,
			decodeJWTPayload(t, pt5)["jti"]).Scan(context.Background(), &live))
		assert.Equal(t, 1, live, "only the earlier write token stands: the step-up's was revoked")
	})

	t.Run("an auth token is not handed out once the agent token that signed for it is revoked during issuance", func(t *testing.T) {
		res7 := newTestResource(t)
		pt7 := p.approvedPersonToken(t, k, token, res7.url) // under token
		// A second agent token on the same key: the person token still
		// verifies, but it hangs from the first.
		second := p.bootstrap(t, k, p.assertion(t, nil))
		require.Equal(t, http.StatusOK, second.status, "body=%v", second.body)
		token2 := second.body["agent_token"].(string)

		var fired atomic.Bool
		jti := decodeJWTPayload(t, token2)["jti"]
		res7.rotate(t, func() {
			if _, err := testDB.NewRaw(`UPDATE issued_credentials SET is_revoked = true WHERE jti = ?`, jti).Exec(context.Background()); err == nil {
				fired.Store(true)
			}
		})
		got := p.authToken(t, k, token2, res7.token(t, k, pt7, "export"), pt7) // pre-approved
		require.True(t, fired.Load(), "the keys were fetched after the agent token was checked")
		assert.Equal(t, http.StatusUnauthorized, got.status, "body=%v", got.body)
		assert.Contains(t, got.headers.Get("Signature-Error"), "revoked_jwt")
		var live int
		require.NoError(t, testDB.NewRaw(`SELECT count(*) FROM issued_credentials WHERE parent_jti = ? AND grant_type = 'aauth_auth' AND NOT is_revoked`,
			decodeJWTPayload(t, pt7)["jti"]).Scan(context.Background(), &live))
		assert.Zero(t, live, "the token issued was revoked, never handed out")
	})

	t.Run("refused: the agent's person changed while the resource's keys were fetched", func(t *testing.T) {
		res9 := newTestResource(t)
		pt9 := p.approvedPersonToken(t, k, token, res9.url)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		var fired atomic.Bool
		res9.rotateTo(t, priv, func() {
			if fired.CompareAndSwap(false, true) {
				p.setOwner(t, "someone-else")
			}
		})
		defer p.setOwner(t, psOwner)
		got := p.authToken(t, k, token, res9.token(t, k, pt9, "export"), pt9) // pre-approved
		require.True(t, fired.Load(), "the owner changed during the key fetch")
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "revoked_presented_token", got.body["error"])
	})

	t.Run("refused: a scope over 1 KiB, before anything is stored", func(t *testing.T) {
		words := make([]string, 400) // ~4 KB that no index compression shrinks
		for i := range words {
			b := make([]byte, 5)
			_, _ = rand.Read(b)
			words[i] = fmt.Sprintf("s%x", b)
		}
		got := p.authToken(t, k, token, res.token(t, k, pt, strings.Join(words, " ")), pt)
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "invalid_resource_token", got.body["error"])
	})

	t.Run("refused: a resource key published without alg", func(t *testing.T) {
		res8 := newTestResource(t)
		pt8 := p.approvedPersonToken(t, k, token, res8.url)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		res8.rotateTo(t, priv, nil)
		res8.mu.Lock()
		res8.extra.JWK = aauth.NewJWK(priv.Public(), "").WithID(res8.extra.JWK.Kid(), "sig")
		res8.mu.Unlock()
		got := p.authToken(t, k, token, res8.token(t, k, pt8, "export"), pt8) // pre-approved
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "invalid_resource_token", got.body["error"])
	})

	t.Run("an approval is for one account; another at the resource asks again", func(t *testing.T) {
		res10 := newTestResource(t)
		pt10 := p.approvedPersonToken(t, k, token, res10.url)
		for_ := func(acct string) func(map[string]any) { return func(c map[string]any) { c["account"] = acct } }

		first := p.authToken(t, k, token, res10.token(t, k, pt10, "notes", for_("work@example")), pt10)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		pr, ok := p.prompted(t, pendingID(t, first))
		require.True(t, ok)
		assert.Equal(t, "work@example", pr.Account, "the person is shown the account")
		got := p.decideAndPoll(t, k, token, first, true)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		assert.Equal(t, "work@example", decodeJWTPayload(t, got.body["auth_token"].(string))["account"])

		other := p.authToken(t, k, token, res10.token(t, k, pt10, "notes", for_("home@example")), pt10)
		require.Equal(t, http.StatusAccepted, other.status, "another account is another grant: body=%v", other.body)
		denied := p.decideAndPoll(t, k, token, other, false)
		require.Equal(t, http.StatusForbidden, denied.status, "body=%v", denied.body)

		again := p.authToken(t, k, token, res10.token(t, k, pt10, "notes", for_("work@example")), pt10)
		assert.Equal(t, http.StatusOK, again.status, "the denial for home@ leaves work@'s approval: body=%v", again.body)
	})

	t.Run("refused: an account over 256 bytes", func(t *testing.T) {
		got := p.authToken(t, k, token, res.token(t, k, pt, "read", func(c map[string]any) { c["account"] = strings.Repeat("a", 257) }), pt)
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "invalid_resource_token", got.body["error"])
	})

	t.Run("a resource whose key set also holds keys ZeroID does not implement", func(t *testing.T) {
		res11 := newTestResource(t)
		res11.others = []map[string]any{
			{"kty": "AKP", "alg": "ML-DSA-44", "pub": "AAAA", "kid": "pq-1"},
			{"kty": "OKP", "crv": "Ed448", "x": "AAAA", "alg": "Ed448", "kid": "ed448-1"},
		}
		pt11 := p.approvedPersonToken(t, k, token, res11.url)
		got := p.authToken(t, k, token, res11.token(t, k, pt11, "export"), pt11) // pre-approved
		assert.Equal(t, http.StatusOK, got.status, "the key the kid selects is all that counts: body=%v", got.body)
	})

	t.Run("a resource signing with Ed25519, its key set beside an ES256 key", func(t *testing.T) {
		res6 := newTestResource(t)
		pt6 := p.approvedPersonToken(t, k, token, res6.url)
		_, priv, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		res6.rotateTo(t, priv, nil)
		got := p.authToken(t, k, token, res6.token(t, k, pt6, "export"), pt6) // pre-approved
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		assert.Equal(t, "export", decodeJWTPayload(t, got.body["auth_token"].(string))["scope"])
	})

	t.Run("an approved request is refused once an overlapping scope is denied", func(t *testing.T) {
		res6 := newTestResource(t)
		pt6 := p.approvedPersonToken(t, k, token, res6.url)
		approved := p.authToken(t, k, token, res6.token(t, k, pt6, "read"), pt6)
		require.Equal(t, http.StatusAccepted, approved.status, "body=%v", approved.body)
		denied := p.authToken(t, k, token, res6.token(t, k, pt6, "read write"), pt6)
		require.Equal(t, http.StatusAccepted, denied.status, "body=%v", denied.body)
		require.NotEqual(t, pendingID(t, approved), pendingID(t, denied))
		status, body := p.decide(t, pendingID(t, approved), psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		status, body = p.decide(t, pendingID(t, denied), psOwner, false, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		got := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, approved), token)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "denied", got.body["error"])
	})

	t.Run("an approved request polled with another key than the resource named is denied", func(t *testing.T) {
		first := p.authToken(t, k, token, res.token(t, k, pt, "share"), pt)
		require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
		id := pendingID(t, first)
		status, body := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		k2, token2 := p.enroll(t) // the same agent, another key
		got := p.pendingCall(t, k2, http.MethodGet, "/ps/pending/"+id, token2)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "denied", got.body["error"])
		again := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusGone, again.status, "a 403 ends polling (AAuth 1.0 state machine): %v", again.body)
	})

	refusals := map[string]struct {
		edit func(map[string]any)
		code string
	}{
		"ps names another Person Server":      {func(c map[string]any) { c["ps"] = "https://other-ps.example" }, "invalid_resource_token"},
		"agent_jkt is another key":            {func(c map[string]any) { c["agent_jkt"] = newAgentKey(t).thumbprint() }, "invalid_resource_token"},
		"aud is another server":               {func(c map[string]any) { c["aud"] = []string{"https://as.example"} }, "invalid_resource_token"},
		"presented_jti is another token":      {func(c map[string]any) { c["presented_jti"] = "someone-else" }, "invalid_resource_token"},
		"sub is another person":               {func(c map[string]any) { c["sub"] = "someone-else" }, "invalid_resource_token"},
		"a mission the presented token lacks": {func(c map[string]any) { c["mission_s256"] = "abc" }, "invalid_resource_token"},
		"a lifetime over five minutes":        {func(c map[string]any) { c["exp"] = time.Now().Add(10 * time.Minute) }, "invalid_resource_token"},
		"issued in the future": {func(c map[string]any) {
			c["iat"], c["exp"] = time.Now().Add(3*time.Minute), time.Now().Add(5*time.Minute)
		}, "clock_skew"},
		"expired": {func(c map[string]any) {
			c["iat"], c["exp"] = time.Now().Add(-4*time.Minute), time.Now().Add(-time.Second)
		}, "expired_resource_token"},
		"the resource's own interaction": {func(c map[string]any) {
			c["interaction"] = map[string]string{"url": "https://api.example/i", "code": "X"}
		}, "invalid_request"},
	}
	for name, tc := range refusals {
		t.Run("refused: "+name, func(t *testing.T) {
			got := p.authToken(t, k, token, res.token(t, k, pt, "read", tc.edit), pt)
			assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
			assert.Equal(t, tc.code, got.body["error"])
		})
	}

	t.Run("refused: a resource token another key signed", func(t *testing.T) {
		other := newTestResource(t)
		forged := other.token(t, k, pt, "read", func(c map[string]any) { c["iss"] = res.url })
		got := p.authToken(t, k, token, forged, pt)
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "invalid_resource_token", got.body["error"])
	})

	t.Run("refused: another agent's presented token", func(t *testing.T) {
		k2, token2 := p.enroll(t)
		got := p.authToken(t, k2, token2, res.token(t, k2, pt, "read"), pt)
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "invalid_presented_token", got.body["error"])
	})

	t.Run("revoking the presented token revokes the auth tokens issued on it, and refuses it", func(t *testing.T) {
		got := p.authToken(t, k, token, res.token(t, k, pt, "read"), pt)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		child := decodeJWTPayload(t, got.body["auth_token"].(string))["jti"].(string)
		p.revokeAgentToken(t, pt) // by jti: the person token's row
		assert.Equal(t, true, p.credential(t, child)["is_revoked"], "the cascade reached the auth token")
		// Refused before anyone is asked, not only at issuance.
		for _, scope := range []string{"read", "audit"} {
			again := p.authToken(t, k, token, res.token(t, k, pt, scope), pt)
			assert.Equal(t, http.StatusBadRequest, again.status, "%s: body=%v", scope, again.body)
			assert.Equal(t, "revoked_presented_token", again.body["error"], scope)
		}
	})

	t.Run("refused: the agent's person changed since the presented token", func(t *testing.T) {
		pt3 := p.approvedPersonToken(t, k, token, res.url)
		p.setOwner(t, "someone-new")
		t.Cleanup(func() { p.setOwner(t, psOwner) })
		got := p.authToken(t, k, token, res.token(t, k, pt3, "read"), pt3)
		assert.Equal(t, http.StatusBadRequest, got.status, "body=%v", got.body)
		assert.Equal(t, "revoked_presented_token", got.body["error"])
	})
}

// TestAAuthPersonServerAuthTokenPresentedExpires: an approved auth request
// whose presented token expired before the poll can never be issued: it is
// answered once, then gone.
func TestAAuthPersonServerAuthTokenPresentedExpires(t *testing.T) {
	p, _ := newPSFed(t)
	res := newTestResource(t)
	k, token := p.enroll(t)
	// Tokens from now on live 2 seconds.
	status, body := p.f.call(t, http.MethodPatch, "/credential-policies/"+p.policy, map[string]any{"max_ttl_seconds": 2}, p.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)
	pt := p.approvedPersonToken(t, k, token, res.url)
	first := p.authToken(t, k, token, res.token(t, k, pt, "write"), pt)
	require.Equal(t, http.StatusAccepted, first.status, "body=%v", first.body)
	time.Sleep(time.Until(time.Unix(int64(decodeJWTPayload(t, pt)["exp"].(float64)), 0).Add(100 * time.Millisecond)))
	got := p.decideAndPoll(t, k, token, first, true)
	assert.Equal(t, http.StatusRequestTimeout, got.status, "body=%v", got.body)
	assert.Equal(t, "expired", got.body["error"], "a poll takes the polling codes")
	again := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, first), token)
	assert.Equal(t, http.StatusGone, again.status, "final: not reopened, %v", again.body)
}

// TestAAuthAuthTokensMigration applies migration 097's down and up scripts
// with an auth request pending, in a transaction it rolls back.
func TestAAuthAuthTokensMigration(t *testing.T) {
	p, _ := newPSFed(t)
	res := newTestResource(t)
	k, token := p.enroll(t)
	pt := p.approvedPersonToken(t, k, token, res.url)
	pendingID(t, p.authToken(t, k, token, res.token(t, k, pt, "write"), pt))

	ctx := context.Background()
	const name = "097_aauth_auth_tokens"
	up, err := fs.ReadFile(zeroid.MigrationFiles(), name+".up.sql")
	require.NoError(t, err)
	down, err := fs.ReadFile(zeroid.MigrationFiles(), name+".down.sql")
	require.NoError(t, err)
	tx, err := testDB.BeginTx(ctx, &sql.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	const scopeColumn = `SELECT count(*) FROM information_schema.columns WHERE table_name = 'aauth_ps_pending' AND column_name = 'scope'`
	count := func(q string) int {
		var n int
		require.NoError(t, tx.QueryRowContext(ctx, q).Scan(&n))
		return n
	}
	_, err = tx.ExecContext(ctx, string(down))
	require.NoError(t, err)
	assert.Zero(t, count(scopeColumn))
	_, err = tx.ExecContext(ctx, string(up))
	require.NoError(t, err)
	assert.Equal(t, 1, count(scopeColumn))
	assert.Equal(t, 0, count(`SELECT count(*) FROM aauth_ps_pending WHERE kind = 'auth'`), "down removed the auth requests")
}

// TestAAuthConformanceMigration applies migration 098's down and up scripts
// inside a transaction that is rolled back, with a decision for a named
// account and a pending one present: down must not collide on the keys it
// restores, and up must restore the columns.
func TestAAuthConformanceMigration(t *testing.T) {
	p, _ := newPSFed(t)
	res := newTestResource(t)
	k, token := p.enroll(t)
	pt := p.approvedPersonToken(t, k, token, res.url)
	acct := func(a string) func(map[string]any) { return func(c map[string]any) { c["account"] = a } }
	decided := p.authToken(t, k, token, res.token(t, k, pt, "notes", acct("work@example")), pt)
	require.Equal(t, http.StatusOK, p.decideAndPoll(t, k, token, decided, true).status)
	pendingID(t, p.authToken(t, k, token, res.token(t, k, pt, "notes", acct("home@example")), pt))

	ctx := context.Background()
	const name = "098_aauth_ps_conformance"
	up, err := fs.ReadFile(zeroid.MigrationFiles(), name+".up.sql")
	require.NoError(t, err)
	down, err := fs.ReadFile(zeroid.MigrationFiles(), name+".down.sql")
	require.NoError(t, err)
	tx, err := testDB.BeginTx(ctx, &sql.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	columns := `SELECT count(*) FROM information_schema.columns WHERE
		(table_name IN ('aauth_ps_pending', 'aauth_ps_consents') AND column_name = 'account')
		OR (table_name = 'aauth_ps_pending' AND column_name = 'interacting_at')
		OR (table_name = 'issued_credentials' AND column_name = 'audience')`
	count := func(q string) int {
		var n int
		require.NoError(t, tx.QueryRowContext(ctx, q).Scan(&n))
		return n
	}
	require.Equal(t, 4, count(columns))
	_, err = tx.ExecContext(ctx, string(down))
	require.NoError(t, err)
	assert.Zero(t, count(columns))

	// As 097 left them: a waiting auth request whose verified request names
	// an account, and an auth approval that recorded none.
	// This test's agent only: other tests leave rows of their own.
	_, err = tx.ExecContext(ctx, `UPDATE aauth_ps_pending SET status = 'pending', expires_at = now() + interval '5 minutes'
		WHERE identity_id = ? AND kind = 'auth' AND auth_request->>'account' = 'home@example'`, p.agent)
	require.NoError(t, err)
	_, err = tx.ExecContext(ctx, `INSERT INTO aauth_ps_consents
		(identity_id, person_user_id, resource, kind, scope, account_id, project_id, approved, decided_at, expires_at)
		SELECT identity_id, person_user_id, resource, 'auth', 'notes', account_id, project_id, true, now(), now() + interval '1 day'
		FROM aauth_ps_pending WHERE identity_id = ? AND kind = 'auth' AND auth_request->>'account' = 'home@example'`, p.agent)
	require.NoError(t, err)

	// And one whose account, unbounded before, is too long to index: about
	// 3 KB that does not compress.
	_, err = tx.ExecContext(ctx, `UPDATE aauth_ps_pending SET status = 'pending', expires_at = now() + interval '5 minutes', scope = 'long',
		auth_request = jsonb_set(auth_request, '{account}', to_jsonb((SELECT string_agg(md5(i::text), '') FROM generate_series(1, 100) i)))
		WHERE identity_id = ? AND kind = 'auth' AND auth_request->>'account' = 'work@example'`, p.agent)
	require.NoError(t, err)

	_, err = tx.ExecContext(ctx, string(up))
	require.NoError(t, err, "a long legacy account does not stop the upgrade")
	assert.Equal(t, 4, count(columns))
	assert.Equal(t, 1, count(`SELECT count(*) FROM aauth_ps_pending WHERE status = 'expired' AND octet_length(auth_request->>'account') > 256 AND identity_id = '`+p.agent+`'`),
		"it is expired, its account never truncated")
	assert.Equal(t, 1, count(`SELECT count(*) FROM aauth_ps_pending WHERE status = 'pending' AND account = 'home@example' AND identity_id = '`+p.agent+`'`),
		"a waiting request takes its account from its verified request")
	assert.Zero(t, count(`SELECT count(*) FROM aauth_ps_consents WHERE kind = 'auth' AND approved`),
		"an approval that recorded no account is dropped: the agent asks again")
}
