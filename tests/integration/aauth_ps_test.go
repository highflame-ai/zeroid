package integration_test

// AAuth Person Server (internal/aauth/personserver), co-hosted with the
// Agent Provider: its own metadata and keys under the shared issuer, and
// person tokens issued once the agent's person consents through the
// decision API.

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid"
)

const psOwner = "user-test-owner" // newAAuthFedWith's agent owner

// withPersonServer turns the Person Server on with its own key.
func withPersonServer(t *testing.T, issuer string) (func(*zeroid.Config), ed25519.PrivateKey) {
	path, priv := writeAAuthKey(t)
	return func(c *zeroid.Config) {
		c.AAuth.PersonServer = zeroid.AAuthPersonServerConfig{Enabled: true, Issuer: issuer, SigningKeyPath: path,
			SubjectSecret: strings.Repeat("k", 32), InteractionURL: "https://consent.zeroid.test/aauth"}
	}, priv
}

// psFed is an aauthFed with the Person Server on, a consent notifier that
// records its prompts, and the test admin authentication (calling
// identities).
type psFed struct {
	*aauthFed
	mu      sync.Mutex
	prompts []zeroid.AAuthConsentPrompt
}

func newPSFed(t *testing.T) (*psFed, ed25519.PrivateKey) {
	t.Helper()
	mutate, psPriv := withPersonServer(t, "")
	p := &psFed{aauthFed: newAAuthFedWith(t, mutate, "aauth_agent", "aauth_subagent", "aauth_person", "aauth_auth")}
	p.f.srv.SetAAuthConsentNotifier(func(_ context.Context, pr zeroid.AAuthConsentPrompt) error {
		p.mu.Lock()
		defer p.mu.Unlock()
		p.prompts = append(p.prompts, pr)
		return nil
	})
	p.f.srv.AdminAuth(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if id := r.Header.Get(testCallerIdentityIDHeader); id != "" {
				r = r.WithContext(zeroid.WithCallerIdentity(r.Context(), zeroid.CallerIdentity{IdentityID: id}))
			}
			next.ServeHTTP(w, r)
		})
	})
	return p, psPriv
}

// prompted returns the prompt for pending id, waiting briefly for the
// notifier, which runs off the request.
func (p *psFed) prompted(t *testing.T, id string) (zeroid.AAuthConsentPrompt, bool) {
	t.Helper()
	for range 50 {
		p.mu.Lock()
		for _, pr := range p.prompts {
			if pr.PendingID == id {
				p.mu.Unlock()
				return pr, true
			}
		}
		p.mu.Unlock()
		time.Sleep(20 * time.Millisecond)
	}
	return zeroid.AAuthConsentPrompt{}, false
}

// setAllowedResources sets the policy's aauth_allowed_resources; none
// clears it.
func (p *psFed) setAllowedResources(t *testing.T, resources ...string) {
	t.Helper()
	if resources == nil {
		resources = []string{} // an empty list clears it; null leaves it
	}
	status, body := p.f.call(t, http.MethodPatch, "/credential-policies/"+p.policy,
		map[string]any{"aauth_allowed_resources": resources}, p.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)
}

func (p *psFed) promptCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.prompts)
}

// enroll bootstraps a fresh key for the fed's agent and returns its token.
func (a *aauthFed) enroll(t *testing.T) (agentKey, string) {
	t.Helper()
	k := newAgentKey(t)
	res := a.bootstrap(t, k, a.assertion(t, nil))
	require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
	return k, res.body["agent_token"].(string)
}

// psRequest signs a POST to a Person Server path under the jwt scheme.
func (a *aauthFed) psRequest(t *testing.T, k agentKey, path, agentToken, authority string) apResponse {
	t.Helper()
	return a.psPost(t, k, path, agentToken, authority, `{"resource":"https://api.example"}`)
}

func (a *aauthFed) psPost(t *testing.T, k agentKey, path, agentToken, authority, body string) apResponse {
	t.Helper()
	return a.do(t, a.signedAP(t, k, path, `sig=jwt;jwt="`+agentToken+`"`, body, authority, time.Now()))
}

// personToken asks POST /ps/person for resource.
func (a *aauthFed) personToken(t *testing.T, k agentKey, agentToken, resource string, extra ...string) apResponse {
	t.Helper()
	body := `{"resource":"` + resource + `"` + strings.Join(extra, "") + `}`
	return a.psPost(t, k, "/ps/person", agentToken, aauthHost, body)
}

// pendingCall makes a signed, bodiless GET (a poll) or DELETE (a cancel) of
// a pending URL.
func (a *aauthFed) pendingCall(t *testing.T, k agentKey, method, location, agentToken string) apResponse {
	t.Helper()
	return a.do(t, a.pendingReq(t, k, method, location, agentToken))
}

func (a *aauthFed) pendingReq(t *testing.T, k agentKey, method, location, agentToken string) *http.Request {
	t.Helper()
	return pendingReqTo(t, k, method, a.f.http.URL, aauthHost, location, agentToken)
}

// pendingReqTo is a signed, bodiless request to location on the server at
// base, signed for authority.
func pendingReqTo(t *testing.T, k agentKey, method, serverURL, authority, location, agentToken string) *http.Request {
	t.Helper()
	req, err := http.NewRequest(method, serverURL+location, nil)
	require.NoError(t, err)
	req.Host = authority
	sigKey := `sig=jwt;jwt="` + agentToken + `"`
	req.Header.Set("Signature-Key", sigKey)
	params := fmt.Sprintf(`("@method" "@authority" "@path" "signature-key");created=%d`, time.Now().Unix())
	base := strings.Join([]string{
		`"@method": ` + method, `"@authority": ` + authority, `"@path": ` + location,
		`"signature-key": ` + sigKey, `"@signature-params": ` + params,
	}, "\n")
	req.Header.Set("Signature-Input", "sig="+params)
	req.Header.Set("Signature", "sig=:"+base64.StdEncoding.EncodeToString(k.sign(base))+":")
	return req
}

// decide posts the person's decision on pending id through the decision API.
func (a *aauthFed) decide(t *testing.T, id, userID string, approve bool, headers map[string]string) (int, map[string]any) {
	t.Helper()
	return a.f.call(t, http.MethodPost, "/aauth/person-server/pending/"+id+"/decision",
		map[string]any{"user_id": userID, "approve": approve}, headers)
}

// requirementCode is the interaction code in res's AAuth-Requirement.
func requirementCode(t *testing.T, res apResponse) string {
	t.Helper()
	_, code, ok := strings.Cut(res.headers.Get("AAuth-Requirement"), `code="`)
	require.True(t, ok, "no code in %q", res.headers.Get("AAuth-Requirement"))
	return strings.TrimSuffix(code, `"`)
}

// lookup looks an interaction code up through the decision API.
func (p *psFed) lookup(t *testing.T, code string) (int, map[string]any) {
	t.Helper()
	return p.f.call(t, http.MethodPost, "/aauth/person-server/pending/lookup", map[string]any{"code": code}, p.tn.headers)
}

// clearCodeFailures forgets every tenant's unrecognized codes, now and when t ends.
func clearCodeFailures(t *testing.T) {
	clear := func() {
		_, _ = testDB.NewRaw(`DELETE FROM aauth_ps_rate_limits WHERE key LIKE 'code:%'`).Exec(context.Background())
	}
	clear()
	t.Cleanup(clear)
}

func pendingID(t *testing.T, res apResponse) string {
	t.Helper()
	require.Equal(t, http.StatusAccepted, res.status, "body=%v", res.body)
	loc := res.headers.Get("Location")
	require.True(t, strings.HasPrefix(loc, "/ps/pending/"), "Location %q", loc)
	return strings.TrimPrefix(loc, "/ps/pending/")
}

func TestAAuthPersonServerCoHosted(t *testing.T) {
	p, psPriv := newPSFed(t)

	t.Run("one issuer, two metadata documents, two keys", func(t *testing.T) {
		ps := p.getJSON(t, "/.well-known/aauth-person.json")
		ap := p.getJSON(t, "/.well-known/aauth-agent.json")
		assert.Equal(t, federationIssuer, ps["issuer"])
		assert.Equal(t, ap["issuer"], ps["issuer"], "co-hosted roles share the issuer")
		assert.Equal(t, federationIssuer+"/ps/jwks.json", ps["jwks_uri"])

		var psKeys, apKeys struct{ Keys []map[string]any }
		require.NoError(t, json.Unmarshal(p.getRaw(t, "/ps/jwks.json"), &psKeys))
		require.NoError(t, json.Unmarshal(p.getRaw(t, "/ap/jwks.json"), &apKeys))
		require.Len(t, psKeys.Keys, 1)
		assert.Equal(t, "Ed25519", psKeys.Keys[0]["alg"])
		assert.Equal(t, base64.RawURLEncoding.EncodeToString(psPriv.Public().(ed25519.PublicKey)), psKeys.Keys[0]["x"])
		assert.NotEqual(t, apKeys.Keys[0]["x"], psKeys.Keys[0]["x"], "each role has its own key")
	})

	t.Run("agent tokens name the co-hosted Person Server", func(t *testing.T) {
		_, token := p.enroll(t)
		assert.Equal(t, federationIssuer, decodeJWTPayload(t, token)["ps"])
	})

	t.Run("the auth token endpoint wants a resource token and a presented token", func(t *testing.T) {
		k, token := p.enroll(t)
		res := p.psRequest(t, k, "/ps/token", token, aauthHost)
		assert.Equal(t, http.StatusBadRequest, res.status, "body=%v", res.body)
		assert.Equal(t, "invalid_request", res.body["error"])
	})

	t.Run("an agent token signed with the Person Server's key is refused", func(t *testing.T) {
		k, token := p.enroll(t)
		res := p.psRequest(t, k, "/ps/person", resign(t, token, psPriv), aauthHost)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "invalid_jwt")
	})

	t.Run("a sub-agent is refused: its parent requests for it", func(t *testing.T) {
		pk, parent := p.enroll(t)
		child := newAgentKey(t)
		res := p.subagent(t, pk, parent, child, "ps1")
		require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
		got := p.psRequest(t, child, "/ps/person", res.body["agent_token"].(string), aauthHost)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "denied", got.body["error"], "AAuth 1.0: a sub-agent's token request is denied")
	})

	t.Run("a revoked agent token is refused", func(t *testing.T) {
		k, token := p.enroll(t)
		p.revokeAgentToken(t, token)
		res := p.psRequest(t, k, "/ps/person", token, aauthHost)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "revoked_jwt")
	})

	t.Run("an agent token with no credential row is refused", func(t *testing.T) {
		k, token := p.enroll(t)
		_, err := testDB.NewRaw(`DELETE FROM issued_credentials WHERE jti = ?`, decodeJWTPayload(t, token)["jti"]).Exec(context.Background())
		require.NoError(t, err)
		res := p.psRequest(t, k, "/ps/person", token, aauthHost)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "revoked_jwt")
	})

	t.Run("consent, then a person token", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		first := p.personToken(t, k, token, resource, `,"justification":"to read your calendar"`)
		id := pendingID(t, first)
		assert.Equal(t, "requirement=approval", first.headers.Get("AAuth-Requirement"))
		assert.Equal(t, "5", first.headers.Get("Retry-After"))

		pr, ok := p.prompted(t, id)
		require.True(t, ok, "the notifier was not called")
		assert.Equal(t, psOwner, pr.PersonUserID)
		assert.Equal(t, resource, pr.Resource)
		assert.Equal(t, "to read your calendar", pr.Justification)
		assert.Equal(t, p.agent, pr.AgentIdentityID)

		poll := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusAccepted, poll.status, "body=%v", poll.body)

		status, view := p.f.call(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", view)
		assert.Equal(t, resource, view["resource"])
		assert.Equal(t, "pending", view["status"])

		status, body := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)

		got := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		pt := got.body["person_token"].(string)
		assert.Equal(t, "aa-person+jwt", decodeJWTHeader(t, pt)["typ"])
		claims := decodeJWTPayload(t, pt)
		assert.Equal(t, federationIssuer, claims["iss"])
		assert.Equal(t, "aauth-person.json", claims["dwk"])
		assert.Equal(t, []any{resource}, claims["aud"], "one audience: the resource")
		assert.Equal(t, k.x, claims["cnf"].(map[string]any)["jwk"].(map[string]any)["x"])
		assert.NotContains(t, claims, "scope")
		assert.NotEqual(t, psOwner, claims["sub"], "the sub is directed, never the user id")
		agentExp := decodeJWTPayload(t, token)["exp"].(float64)
		assert.LessOrEqual(t, claims["exp"].(float64), agentExp, "never past the agent token")

		row := p.credential(t, claims["jti"].(string))
		assert.Equal(t, "aauth_person", row["grant_type"])
		assert.Equal(t, decodeJWTPayload(t, token)["jti"], row["parent_jti"])

		gone := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusGone, gone.status, "the answer is delivered once")

		t.Run("remembered: the next request needs no prompt", func(t *testing.T) {
			before := p.promptCount()
			again := p.personToken(t, k, token, resource)
			require.Equal(t, http.StatusOK, again.status, "body=%v", again.body)
			assert.Equal(t, claims["sub"], decodeJWTPayload(t, again.body["person_token"].(string))["sub"])
			assert.Equal(t, before, p.promptCount())
		})

		t.Run("the same sub after the agent moves to a new key", func(t *testing.T) {
			k2, token2 := p.enroll(t)
			again := p.personToken(t, k2, token2, resource)
			require.Equal(t, http.StatusOK, again.status, "body=%v", again.body)
			assert.Equal(t, claims["sub"], decodeJWTPayload(t, again.body["person_token"].(string))["sub"])
		})

		t.Run("another resource sees another sub", func(t *testing.T) {
			other := "https://" + uid("res") + ".example"
			id := pendingID(t, p.personToken(t, k, token, other))
			status, body := p.decide(t, id, psOwner, true, p.tn.headers)
			require.Equal(t, http.StatusOK, status, "%v", body)
			got := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
			require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
			assert.NotEqual(t, claims["sub"], decodeJWTPayload(t, got.body["person_token"].(string))["sub"])
		})

		t.Run("revoking the agent token revokes its person tokens", func(t *testing.T) {
			p.revokeAgentToken(t, token)
			assert.Equal(t, true, p.credential(t, claims["jti"].(string))["is_revoked"])
		})
	})

	t.Run("two polls at once: one gets the token", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		var wg sync.WaitGroup
		got := make([]int, 4)
		for i := range got {
			req := p.pendingReq(t, k, http.MethodGet, "/ps/pending/"+id, token)
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, err := http.DefaultClient.Do(req); err == nil {
					got[i] = resp.StatusCode
					_ = resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		assert.ElementsMatch(t, []int{http.StatusOK, http.StatusGone, http.StatusGone, http.StatusGone}, got)
	})

	t.Run("Prefer: wait holds the poll until the person decides", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		req := p.pendingReq(t, k, http.MethodGet, "/ps/pending/"+id, token)
		req.Header.Set("Prefer", "wait=8")
		type answer struct {
			status  int
			applied string
			took    time.Duration
		}
		done := make(chan answer, 1)
		start := time.Now()
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				done <- answer{}
				return
			}
			_ = resp.Body.Close()
			done <- answer{resp.StatusCode, resp.Header.Get("Preference-Applied"), time.Since(start)}
		}()
		time.Sleep(700 * time.Millisecond)
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		got := <-done
		assert.Equal(t, http.StatusOK, got.status, "the held poll gets the token")
		assert.Equal(t, "wait=8", got.applied)
		assert.Less(t, got.took, 4*time.Second, "answered when the person decided, not at the end of the wait")
	})

	t.Run("a repeat request reuses the open one", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		id := pendingID(t, p.personToken(t, k, token, resource))
		_, ok := p.prompted(t, id)
		require.True(t, ok)
		before := p.promptCount()
		assert.Equal(t, id, pendingID(t, p.personToken(t, k, token, resource)))
		time.Sleep(100 * time.Millisecond)
		assert.Equal(t, before, p.promptCount(), "no second prompt")
	})

	t.Run("interaction: the agent sends its person with a code, which works once", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		res := p.personToken(t, k, token, resource, `,"capabilities":["interaction"]`)
		id := pendingID(t, res)
		req := res.headers.Get("AAuth-Requirement")
		require.True(t, strings.HasPrefix(req, `requirement=interaction;url="https://consent.zeroid.test/aauth";code="`), req)
		code := requirementCode(t, res)

		// An agent retrying (a timeout, say) gets the same request and code.
		again := p.personToken(t, k, token, resource, `,"capabilities":["interaction"]`)
		assert.Equal(t, id, pendingID(t, again))
		assert.Equal(t, req, again.headers.Get("AAuth-Requirement"))

		status, view := p.lookup(t, strings.ToLower(code))
		require.Equal(t, http.StatusOK, status, "%v", view)
		assert.Equal(t, id, view["id"])

		// Consumed on arrival (AAuth 1.0 "Interaction Code Format").
		status, _ = p.lookup(t, code)
		assert.Equal(t, http.StatusGone, status, "a code works once")
		for range 12 { // page reloads: past the tenant's budget for unrecognized codes
			status, _ = p.lookup(t, code)
			require.Equal(t, http.StatusGone, status, "a used code is not a guess")
		}
		poll := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		require.Equal(t, http.StatusAccepted, poll.status, "body=%v", poll.body)
		assert.Equal(t, "interacting", poll.body["status"], "the agent stops prompting its person")
		again = p.personToken(t, k, token, resource, `,"capabilities":["interaction"]`)
		assert.Equal(t, id, pendingID(t, again))
		assert.Equal(t, "interacting", again.body["status"], "a repeat request says what a poll does")
		assert.Empty(t, again.headers.Get("AAuth-Requirement"), "and does not hand out the used code")
		status, _ = p.lookup(t, code)
		assert.Equal(t, http.StatusGone, status, "a repeat request does not bring the code back")

		status, body := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
	})

	t.Run("interaction: a cancelled request's code is invalid, not expired", func(t *testing.T) {
		k, token := p.enroll(t)
		res := p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		require.Equal(t, http.StatusNoContent, p.pendingCall(t, k, http.MethodDelete, "/ps/pending/"+pendingID(t, res), token).status)
		status, _ := p.lookup(t, requirementCode(t, res))
		assert.Equal(t, http.StatusGone, status)
	})

	t.Run("interaction: a long poll is answered as soon as the person arrives", func(t *testing.T) {
		k, token := p.enroll(t)
		res := p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		code := requirementCode(t, res)
		done := make(chan apResponse, 1)
		go func() {
			req := p.pendingReq(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, res), token)
			req.Header.Set("Prefer", "wait=8")
			done <- p.do(t, req)
		}()
		time.Sleep(700 * time.Millisecond)
		start := time.Now()
		status, _ := p.lookup(t, code)
		require.Equal(t, http.StatusOK, status)
		got := <-done
		assert.Equal(t, http.StatusAccepted, got.status, "body=%v", got.body)
		assert.Equal(t, "interacting", got.body["status"], "the arrival seen during the wait")
		assert.Less(t, time.Since(start), 3*time.Second, "answered on arrival, not at the end of the wait")
	})

	t.Run("interaction: an expired request's code is expired; one opened and left is abandoned", func(t *testing.T) {
		k, token := p.enroll(t)
		left := p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		unseen := p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		status, _ := p.lookup(t, requirementCode(t, left))
		require.Equal(t, http.StatusOK, status)
		for _, res := range []apResponse{left, unseen} {
			_, err := testDB.NewRaw(`UPDATE aauth_ps_pending SET expires_at = now() - interval '1 second' WHERE id = ?`, pendingID(t, res)).Exec(context.Background())
			require.NoError(t, err)
		}
		status, _ = p.lookup(t, requirementCode(t, unseen))
		assert.Equal(t, http.StatusRequestTimeout, status, "expired")
		got := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, left), token)
		assert.Equal(t, http.StatusForbidden, got.status, "body=%v", got.body)
		assert.Equal(t, "abandoned", got.body["error"])
		got = p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, unseen), token)
		assert.Equal(t, http.StatusRequestTimeout, got.status, "body=%v", got.body)
		status, _ = p.lookup(t, requirementCode(t, unseen))
		assert.Equal(t, http.StatusRequestTimeout, status, "still expired once the agent has been told")
		for _, res := range []apResponse{left, unseen} {
			again := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+pendingID(t, res), token)
			assert.Equal(t, http.StatusGone, again.status, "a terminal answer is given once, then 410: %v", again.body)
		}
	})

	t.Run("interaction: unrecognized codes are limited per tenant", func(t *testing.T) {
		clearCodeFailures(t) // the earlier subtests' used codes counted too
		k, token := p.enroll(t)
		res := p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		good := requirementCode(t, res)
		// Twenty guesses at once: a tenant's lookups are serialized, so
		// exactly ten are tried.
		var wg sync.WaitGroup
		var gone, limited atomic.Int64
		for i := range 20 {
			wg.Add(1)
			go func() {
				defer wg.Done()
				status, _ := p.lookup(t, fmt.Sprintf("ZZZZ-%04d", i))
				switch status {
				case http.StatusGone:
					gone.Add(1)
				case http.StatusTooManyRequests:
					limited.Add(1)
				}
			}()
		}
		wg.Wait()
		require.Equal(t, int64(10), gone.Load(), "tried")
		require.Equal(t, int64(10), limited.Load(), "refused before their code was checked")
		status, _ := p.lookup(t, good)
		assert.Equal(t, http.StatusTooManyRequests, status, "every lookup waits out the minute, the right code too")
	})

	t.Run("interaction: right codes never use the budget, however many at once", func(t *testing.T) {
		clearCodeFailures(t)
		k, token := p.enroll(t)
		codes := make([]string, 20)
		for i := range codes {
			res := p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
			codes[i] = requirementCode(t, res)
		}
		var wg sync.WaitGroup
		var ok atomic.Int64
		for _, c := range codes {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if status, _ := p.lookup(t, c); status == http.StatusOK {
					ok.Add(1)
				}
			}()
		}
		wg.Wait()
		assert.Equal(t, int64(20), ok.Load())
		status, _ := p.lookup(t, "ZZZZ-0000")
		assert.Equal(t, http.StatusGone, status, "a wrong code is still tried: nothing was spent")
	})

	t.Run("refused: a decision from anyone but the agent's person", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		status, _ := p.decide(t, id, "someone-else", true, p.tn.headers)
		assert.Equal(t, http.StatusForbidden, status)
		poll := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusAccepted, poll.status, "still pending")
	})

	t.Run("refused: the decision API called as a registered identity", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		caller := maps.Clone(p.tn.headers)
		caller[testCallerIdentityIDHeader] = p.agent
		status, _ := p.decide(t, id, psOwner, true, caller)
		assert.Equal(t, http.StatusForbidden, status)
		status, _ = p.f.call(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, caller)
		assert.Equal(t, http.StatusForbidden, status)
	})

	t.Run("refused: another tenant cannot see or decide the request", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		other := newTITenant(t)
		status, _ := p.f.call(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, other.headers)
		assert.Equal(t, http.StatusNotFound, status)
		status, _ = p.decide(t, id, psOwner, true, other.headers)
		assert.Equal(t, http.StatusNotFound, status)
	})

	t.Run("refused: a poll by another agent", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		ok, otherToken := p.otherAgent(t)
		res := p.pendingCall(t, ok, http.MethodGet, "/ps/pending/"+id, otherToken)
		assert.Equal(t, http.StatusNotFound, res.status, "body=%v", res.body)
	})

	t.Run("refused: denied, then refused at once for a while", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		id := pendingID(t, p.personToken(t, k, token, resource))
		status, _ := p.decide(t, id, psOwner, false, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		res := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusForbidden, res.status)
		assert.Equal(t, "denied", res.body["error"])
		again := p.personToken(t, k, token, resource)
		assert.Equal(t, http.StatusForbidden, again.status, "the denial is remembered")
		assert.Equal(t, "denied", again.body["error"])
	})

	t.Run("two first requests at once: one pending request, one prompt", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		body := `{"resource":"` + resource + `"}`
		reqs := []*http.Request{
			p.signedAP(t, k, "/ps/person", `sig=jwt;jwt="`+token+`"`, body, aauthHost, time.Now()),
			p.signedAP(t, k, "/ps/person", `sig=jwt;jwt="`+token+`"`, body, aauthHost, time.Now()),
		}
		locs := make([]string, len(reqs))
		var wg sync.WaitGroup
		for i, req := range reqs {
			wg.Add(1)
			go func() {
				defer wg.Done()
				if resp, err := http.DefaultClient.Do(req); err == nil {
					locs[i] = resp.Header.Get("Location")
					_ = resp.Body.Close()
				}
			}()
		}
		wg.Wait()
		require.NotEmpty(t, locs[0])
		assert.Equal(t, locs[0], locs[1], "the same pending URL")
		time.Sleep(100 * time.Millisecond)
		var n int
		p.mu.Lock()
		for _, pr := range p.prompts {
			if pr.Resource == resource {
				n++
			}
		}
		p.mu.Unlock()
		assert.Equal(t, 1, n, "one prompt")
	})

	t.Run("an expired request is replaced, and still answers 408", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		old := pendingID(t, p.personToken(t, k, token, resource))
		_, err := testDB.NewRaw(`UPDATE aauth_ps_pending SET expires_at = NOW() - INTERVAL '1 second' WHERE id = ?`, old).Exec(context.Background())
		require.NoError(t, err)
		fresh := pendingID(t, p.personToken(t, k, token, resource))
		assert.NotEqual(t, old, fresh)
		assert.Equal(t, http.StatusRequestTimeout, p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+old, token).status)
		assert.Equal(t, http.StatusAccepted, p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+fresh, token).status)
	})

	t.Run("an approval survives a failed issuance: the next poll gets the token", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		setGrants := func(grants ...string) {
			status, body := p.f.call(t, http.MethodPatch, "/credential-policies/"+p.policy, map[string]any{"allowed_grant_types": grants}, p.tn.headers)
			require.Equal(t, http.StatusOK, status, "%v", body)
		}
		setGrants("aauth_agent", "aauth_subagent")
		refused := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		setGrants("aauth_agent", "aauth_subagent", "aauth_person")
		assert.Equal(t, http.StatusForbidden, refused.status, "the policy no longer allows person tokens: %v", refused.body)
		got := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
	})

	t.Run("refused: a request that times out", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		_, err := testDB.NewRaw(`UPDATE aauth_ps_pending SET expires_at = NOW() - INTERVAL '1 second' WHERE id = ?`, id).Exec(context.Background())
		require.NoError(t, err)
		res := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusRequestTimeout, res.status)
		assert.Equal(t, "expired", res.body["error"])
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		assert.Equal(t, http.StatusConflict, status, "too late to decide")
	})

	t.Run("cancelled by the agent", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		assert.Equal(t, http.StatusNoContent, p.pendingCall(t, k, http.MethodDelete, "/ps/pending/"+id, token).status)
		assert.Equal(t, http.StatusGone, p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token).status)
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		assert.Equal(t, http.StatusConflict, status)
	})

	t.Run("refused: the agent's person changed after the approval", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		p.setOwner(t, "someone-new")
		defer p.setOwner(t, psOwner)
		res := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusForbidden, res.status, "body=%v", res.body)
		assert.Equal(t, "revoked", res.body["error"], "the agent's binding to the person was revoked")
	})

	t.Run("a poll of an unknown id counts nothing", func(t *testing.T) {
		k, token := p.enroll(t)
		id := uid("nope")
		res := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+id, token)
		assert.Equal(t, http.StatusNotFound, res.status, "body=%v", res.body)
		var n int
		require.NoError(t, testDB.NewRaw(`SELECT count(*) FROM aauth_ps_rate_limits WHERE key = ?`, "poll:"+id).Scan(context.Background(), &n))
		assert.Zero(t, n, "no counter row for an id that does not exist")
	})

	t.Run("refused: an approval not yet collected, once a later request is denied", func(t *testing.T) {
		k, token := p.enroll(t)
		resource := "https://" + uid("res") + ".example"
		old := pendingID(t, p.personToken(t, k, token, resource))
		status, _ := p.decide(t, old, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		// The remembered approval lapses, so a new request asks again.
		_, err := testDB.NewRaw(`UPDATE aauth_ps_consents SET expires_at = NOW() - INTERVAL '1 second' WHERE identity_id = ? AND resource = ?`,
			p.agent, resource).Exec(context.Background())
		require.NoError(t, err)
		fresh := pendingID(t, p.personToken(t, k, token, resource))
		require.NotEqual(t, old, fresh)
		status, _ = p.decide(t, fresh, psOwner, false, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		res := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+old, token)
		assert.Equal(t, http.StatusForbidden, res.status, "body=%v", res.body)
		assert.Equal(t, "denied", res.body["error"])
	})

	t.Run("refused: the agent's person changed while a poll waited", func(t *testing.T) {
		k, token := p.enroll(t)
		id := pendingID(t, p.personToken(t, k, token, "https://"+uid("res")+".example"))
		req := p.pendingReq(t, k, http.MethodGet, "/ps/pending/"+id, token)
		req.Header.Set("Prefer", "wait=8")
		done := make(chan int, 1)
		go func() {
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				done <- 0
				return
			}
			_ = resp.Body.Close()
			done <- resp.StatusCode
		}()
		time.Sleep(700 * time.Millisecond)
		p.setOwner(t, "someone-new")
		defer p.setOwner(t, psOwner)
		status, _ := p.decide(t, id, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, http.StatusForbidden, <-done, "the former owner's approval issues nothing")
	})

	t.Run("a resource the policy does not list is refused before anyone is asked", func(t *testing.T) {
		allowed := "https://" + uid("ci") + ".example"
		k, token := p.enroll(t)
		// Approved for a resource while the policy allowed any.
		approved := pendingID(t, p.personToken(t, k, token, "https://"+uid("docs")+".example"))
		status, _ := p.decide(t, approved, psOwner, true, p.tn.headers)
		require.Equal(t, http.StatusOK, status)

		p.setAllowedResources(t, allowed)
		defer p.setAllowedResources(t)
		before := p.promptCount()
		res := p.personToken(t, k, token, "https://"+uid("docs")+".example", `,"capabilities":["interaction"]`)
		assert.Equal(t, http.StatusForbidden, res.status, "body=%v", res.body)
		assert.Equal(t, "denied", res.body["error"])
		assert.Equal(t, before, p.promptCount(), "nobody was asked")

		got := p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+approved, token)
		assert.Equal(t, http.StatusForbidden, got.status, "an approval from before the policy narrowed issues nothing: %v", got.body)
		assert.Equal(t, "denied", got.body["error"])
		assert.Equal(t, http.StatusGone, p.pendingCall(t, k, http.MethodGet, "/ps/pending/"+approved, token).status, "answered once")

		assert.Equal(t, http.StatusAccepted, p.personToken(t, k, token, allowed).status, "a listed resource still asks")
	})

	t.Run("refused: a policy listing something that is not a resource", func(t *testing.T) {
		for _, bad := range [][]string{{"https://api.example/path"}, {"http://api.example"}, {"https://a.example", "https://a.example"}} {
			status, _ := p.f.call(t, http.MethodPatch, "/credential-policies/"+p.policy,
				map[string]any{"aauth_allowed_resources": bad}, p.tn.headers)
			assert.Equal(t, http.StatusBadRequest, status, "%v", bad)
		}
	})

	t.Run("refused: an agent with no person", func(t *testing.T) {
		k, token := p.enroll(t)
		p.setOwner(t, "")
		defer p.setOwner(t, psOwner)
		res := p.personToken(t, k, token, "https://"+uid("res")+".example")
		assert.Equal(t, http.StatusForbidden, res.status)
		assert.Equal(t, "user_unreachable", res.body["error"])
	})

	t.Run("refused: no way to reach the person", func(t *testing.T) {
		p.f.srv.SetAAuthConsentNotifier(nil)
		k, token := p.enroll(t)
		res := p.personToken(t, k, token, "https://"+uid("res")+".example")
		assert.Equal(t, http.StatusForbidden, res.status)
		assert.Equal(t, "user_unreachable", res.body["error"])
		// The interaction capability is a way.
		res = p.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		assert.Equal(t, http.StatusAccepted, res.status, "body=%v", res.body)
	})
}

// revokeAgentToken revokes an agent token's credential through the admin API.
func (a *aauthFed) revokeAgentToken(t *testing.T, token string) {
	t.Helper()
	row := a.credential(t, decodeJWTPayload(t, token)["jti"].(string))
	status, body := a.f.call(t, http.MethodPost, "/credentials/"+row["id"].(string)+"/revoke",
		map[string]any{"reason": "test"}, a.tn.headers)
	require.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "revoke: %v", body)
}

// setOwner sets the fed's agent's owner straight in the database: an owner
// change through the API is a separate, guarded path.
func (a *aauthFed) setOwner(t *testing.T, owner string) {
	t.Helper()
	_, err := testDB.NewRaw(`UPDATE identities SET owner_user_id = ? WHERE id = ?`, owner, a.agent).Exec(context.Background())
	require.NoError(t, err)
}

// otherAgent registers a second agent in the fed's tenant, bound to another
// service account, and enrolls it.
func (a *aauthFed) otherAgent(t *testing.T) (agentKey, string) {
	t.Helper()
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id": uid("aauth-agent2"), "identity_type": "agent", "trust_level": "unverified",
		"owner_user_id": psOwner, "credential_policy_id": a.policy,
	}, a.tn.headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	id := decode(t, resp)["id"].(string)
	_ = resp.Body.Close()
	sub := "system:serviceaccount:agents:" + uid("sa2")
	status, body := a.f.bind(t, a.tn, a.rowID, sub, id, false)
	require.Equal(t, http.StatusCreated, status, "bind: %v", body)
	k := newAgentKey(t)
	res := a.bootstrap(t, k, a.assertion(t, map[string]any{"sub": sub}))
	require.Equal(t, http.StatusOK, res.status, "body=%v", res.body)
	return k, res.body["agent_token"].(string)
}

// resign returns token with its signature replaced by one from priv: the
// same header and claims, so only the key differs.
func resign(t *testing.T, token string, priv ed25519.PrivateKey) string {
	t.Helper()
	parts := strings.Split(token, ".")
	require.Len(t, parts, 3)
	input := parts[0] + "." + parts[1]
	return input + "." + base64.RawURLEncoding.EncodeToString(ed25519.Sign(priv, []byte(input)))
}

// TestAAuthPersonServerSharedKey: the co-hosted roles may sign with one key,
// as the draft allows: a verifier tells their tokens apart by typ and dwk,
// not by key. Both publish it, the Person Server takes the agent's request,
// and a token that key signs as a person token is still no agent token.
func TestAAuthPersonServerSharedKey(t *testing.T) {
	mutate, priv := withPersonServer(t, "")
	a := newAAuthFedWith(t, func(c *zeroid.Config) {
		mutate(c)
		c.AAuth.AgentProvider.SigningKeyPath = c.AAuth.PersonServer.SigningKeyPath
	}, "aauth_agent", "aauth_person")

	var apKeys, psKeys struct{ Keys []map[string]any }
	require.NoError(t, json.Unmarshal(a.getRaw(t, "/ap/jwks.json"), &apKeys))
	require.NoError(t, json.Unmarshal(a.getRaw(t, "/ps/jwks.json"), &psKeys))
	assert.Equal(t, apKeys.Keys[0]["x"], psKeys.Keys[0]["x"], "one key, published by both roles")

	k, token := a.enroll(t)
	res := a.personToken(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
	assert.Equal(t, http.StatusAccepted, res.status, "body=%v", res.body)

	h := decodeJWTHeader(t, token)
	h["typ"] = "aa-person+jwt"
	hb, err := json.Marshal(h)
	require.NoError(t, err)
	retyped := resign(t, base64.RawURLEncoding.EncodeToString(hb)+"."+strings.Split(token, ".")[1]+".x", priv)
	res = a.personToken(t, k, retyped, "https://"+uid("res")+".example")
	assert.Equal(t, http.StatusUnauthorized, res.status, "a person-typed token is no agent token, whichever key signed it: %v", res.body)
	assert.Contains(t, res.headers.Get("Signature-Error"), "invalid_jwt")
}

// TestAAuthPersonServerOwnIssuer: with aauth.person_server.issuer, requests
// must be signed for the Person Server's host, not the Agent Provider's, and
// agent tokens name it.
func TestAAuthPersonServerOwnIssuer(t *testing.T) {
	const psHost = "people.zeroid.test"
	mutate, _ := withPersonServer(t, "https://"+psHost)
	a := newAAuthFedWith(t, mutate, "aauth_agent", "aauth_person")
	assert.Equal(t, "https://"+psHost, a.getJSON(t, "/.well-known/aauth-person.json")["issuer"])

	k, token := a.enroll(t)
	assert.Equal(t, "https://"+psHost, decodeJWTPayload(t, token)["ps"])

	wrong := a.psRequest(t, k, "/ps/token", token, aauthHost)
	assert.Equal(t, http.StatusUnauthorized, wrong.status)
	assert.Contains(t, wrong.headers.Get("Signature-Error"), "invalid_signature")

	right := a.psRequest(t, k, "/ps/token", token, psHost)
	assert.Equal(t, http.StatusBadRequest, right.status, "signed for the right host, then refused for its empty body: %v", right.body)
}

// TestAAuthPersonServerSharedRateLimit: two replicas of one deployment share
// the Person Server's per-agent limit, counted in Postgres.
func TestAAuthPersonServerSharedRateLimit(t *testing.T) {
	apKey, _ := writeAAuthKey(t)
	psKey, _ := writeAAuthKey(t)
	mutate := func(c *zeroid.Config) {
		c.AAuth.AgentProvider.SigningKeyPath = apKey
		c.AAuth.PersonServer = zeroid.AAuthPersonServerConfig{Enabled: true, SigningKeyPath: psKey,
			SubjectSecret: strings.Repeat("k", 32), RequestsPerMinute: 2}
	}
	a := newAAuthFedWith(t, mutate, "aauth_agent", "aauth_person")
	_, replica := newAAuthServer(t, mutate)
	k, token := a.enroll(t)
	// The windows are clock minutes: start well inside one.
	if left := time.Until(time.Now().Truncate(time.Minute).Add(time.Minute)); left < 10*time.Second {
		time.Sleep(left + time.Second)
	}
	ask := func(server string) int {
		req := a.signedAP(t, k, "/ps/person", `sig=jwt;jwt="`+token+`"`, `{"resource":"https://api.example"}`, aauthHost, time.Now())
		req.URL.Host = strings.TrimPrefix(server, "http://")
		return a.do(t, req).status
	}
	assert.NotEqual(t, http.StatusTooManyRequests, ask(a.f.http.URL))
	assert.NotEqual(t, http.StatusTooManyRequests, ask(a.f.http.URL))
	assert.Equal(t, http.StatusTooManyRequests, ask(replica.URL), "the other replica counts the same budget")
}
