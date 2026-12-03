package integration_test

// The Person Server trusting a remote AAuth Agent Provider, as two ZeroID
// instances: one runs only the Agent Provider, the other only the Person
// Server, whose tenant trusts the first through an issuer row of kind
// aauth_agent_provider. The Person Server finds the Agent Provider's keys
// through its metadata, as for any remote one.

import (
	"context"
	"database/sql"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid"
)

const remotePSHost = "people.zeroid.test"

type remotePS struct {
	ap       *aauthFed // the remote Agent Provider's instance and its agent
	ps       *httptest.Server
	tn       tiTenant // the Person Server's tenant, which trusts the Agent Provider
	rowID    string
	policyID string
	apFetchs *atomic.Int64 // requests to the Agent Provider's metadata and keys
}

// newRemotePS builds the two instances; rowFields override the trusting
// row's first-contact settings (adopt with no owner by default).
func newRemotePS(t *testing.T, rowFields ...map[string]any) *remotePS {
	t.Helper()
	ap := newAAuthFed(t, "aauth_agent")
	// Its agents name the remote Person Server.
	status, body := ap.f.call(t, http.MethodPatch, "/credential-policies/"+ap.policy,
		map[string]any{"aauth_person_server": "https://" + remotePSHost}, ap.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)

	// The Agent Provider, over TLS at its issuer's host, counting what the
	// Person Server fetches from it.
	fetches := &atomic.Int64{}
	apTLS := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/aauth-agent.json" || r.URL.Path == "/ap/jwks.json" {
			fetches.Add(1)
		}
		ap.f.srv.Router().ServeHTTP(w, r)
	}))
	t.Cleanup(apTLS.Close)
	aauthDialOverrides.Store(aauthHost+":443", apTLS.Listener.Addr().String())
	t.Cleanup(func() { aauthDialOverrides.Delete(aauthHost + ":443") })

	path, _ := writeAAuthKey(t)
	srv, ps := newAAuthServer(t, func(c *zeroid.Config) {
		c.AAuth.AgentProvider.Enabled = false
		c.Token.Issuer, c.Token.AuthCodeIssuer = "https://"+remotePSHost, "https://"+remotePSHost
		c.AAuth.PersonServer = zeroid.AAuthPersonServerConfig{Enabled: true, Issuer: "https://" + remotePSHost, SigningKeyPath: path,
			SubjectSecret: strings.Repeat("r", 32), InteractionURL: "https://consent.zeroid.test/aauth"}
	})
	// A notifier is set, yet an agent with no person must not reach it.
	srv.SetAAuthConsentNotifier(func(context.Context, zeroid.AAuthConsentPrompt) error { return nil })
	srv.AdminAuth(func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
			if id := req.Header.Get(testCallerIdentityIDHeader); id != "" {
				req = req.WithContext(zeroid.WithCallerIdentity(req.Context(), zeroid.CallerIdentity{IdentityID: id}))
			}
			next.ServeHTTP(w, req)
		})
	})
	// The Person Server over TLS at its host too, where the Agent
	// Provider's revocation worker finds it.
	psTLS := httptest.NewTLSServer(srv.Router())
	t.Cleanup(psTLS.Close)
	aauthDialOverrides.Store(remotePSHost+":443", psTLS.Listener.Addr().String())
	t.Cleanup(func() { aauthDialOverrides.Delete(remotePSHost + ":443") })
	r := &remotePS{ap: ap, ps: ps, tn: newTITenant(t), apFetchs: fetches}
	policy := r.call(t, http.MethodPost, "/credential-policies", map[string]any{
		"name": uid("remote-agents"), "allowed_grant_types": []string{"aauth_person"}, "max_ttl_seconds": 3600,
	}, http.StatusCreated)
	rowBody := map[string]any{
		"kind": "aauth_agent_provider", "issuer": federationIssuer, "display_name": "Remote AP", "enabled": true,
		"first_contact": "adopt", "first_contact_project_id": r.tn.project, "first_contact_credential_policy_id": policy["id"],
	}
	for _, f := range rowFields {
		maps.Copy(rowBody, f)
	}
	r.policyID = policy["id"].(string)
	row := r.call(t, http.MethodPost, "/external-issuers", rowBody, http.StatusCreated)
	r.rowID = row["id"].(string)
	// A row holds its issuer for one account; delete it, so the next
	// test's tenant can trust the same Agent Provider.
	t.Cleanup(func() {
		status, out := callJSON(t, r.ps.URL, http.MethodDelete, "/external-issuers/"+r.rowID, nil, r.tn.headers)
		assert.Contains(t, []int{http.StatusOK, http.StatusNoContent}, status, "delete the row: %v", out)
	})
	return r
}

func (r *remotePS) call(t *testing.T, method, path string, body any, want int) map[string]any {
	t.Helper()
	status, out := callJSON(t, r.ps.URL, method, path, body, r.tn.headers)
	require.Equal(t, want, status, "%s %s: %v", method, path, out)
	return out
}

// person asks the Person Server for a person token at resource.
func (r *remotePS) person(t *testing.T, k agentKey, token, resource string, extra ...string) apResponse {
	t.Helper()
	body := `{"resource":"` + resource + `"` + strings.Join(extra, "") + `}`
	req := r.ap.signedAP(t, k, "/ps/person", `sig=jwt;jwt="`+token+`"`, body, remotePSHost, time.Now())
	req.URL.Host = strings.TrimPrefix(r.ps.URL, "http://")
	return r.ap.do(t, req)
}

func (r *remotePS) poll(t *testing.T, k agentKey, token, id string) apResponse {
	t.Helper()
	return r.ap.do(t, pendingReqTo(t, k, http.MethodGet, r.ps.URL, remotePSHost, "/ps/pending/"+id, token))
}

func TestAAuthPersonServerRemoteAgentProvider(t *testing.T) {
	r := newRemotePS(t)
	ctx := context.Background()
	k, token := r.ap.enroll(t)
	require.Equal(t, "https://"+remotePSHost, decodeJWTPayload(t, token)["ps"])

	t.Run("an agent with no person yet can only send one to the consent page", func(t *testing.T) {
		res := r.person(t, k, token, "https://"+uid("res")+".example")
		assert.Equal(t, http.StatusForbidden, res.status, "body=%v", res.body)
		assert.Equal(t, "user_unreachable", res.body["error"])
	})

	var owner = "remote-person-1"
	t.Run("the first approver becomes the agent's person", func(t *testing.T) {
		resource := "https://" + uid("res") + ".example"
		res := r.person(t, k, token, resource, `,"capabilities":["interaction"]`)
		id := pendingID(t, res)
		code := strings.TrimSuffix(strings.SplitN(res.headers.Get("AAuth-Requirement"), `code="`, 2)[1], `"`)
		view := r.call(t, http.MethodPost, "/aauth/person-server/pending/lookup", map[string]any{"code": code}, http.StatusOK)
		assert.Equal(t, "", view["person_user_id"], "nobody yet")

		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+id+"/decision",
			map[string]any{"user_id": owner, "approve": true}, http.StatusOK)

		got := r.poll(t, k, token, id)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		claims := decodeJWTPayload(t, got.body["person_token"].(string))
		assert.Equal(t, "https://"+remotePSHost, claims["iss"])
		assert.Equal(t, []any{resource}, claims["aud"])
		assert.Equal(t, k.x, claims["cnf"].(map[string]any)["jwk"].(map[string]any)["x"])

		var gotOwner string
		require.NoError(t, testDB.NewRaw(`SELECT i.owner_user_id FROM identities i JOIN external_issuer_bindings b ON b.identity_id = i.id
			WHERE b.issuer_id = ? AND b.subject_key = ?`, r.rowID, decodeJWTPayload(t, token)["sub"]).Scan(ctx, &gotOwner))
		assert.Equal(t, owner, gotOwner, "the agent's identity in the Person Server's tenant is bound to its approver")
	})

	t.Run("then only that person decides", func(t *testing.T) {
		id := pendingID(t, r.person(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`))
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+id+"/decision",
			map[string]any{"user_id": "someone-else", "approve": true}, http.StatusForbidden)
	})

	t.Run("two approvers at once: only the first binds the agent", func(t *testing.T) {
		k2, token2 := r.ap.otherAgent(t) // a new agent: first contact adopts it with no person
		var ids []string
		for range 2 {
			ids = append(ids, pendingID(t, r.person(t, k2, token2, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)))
		}
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+ids[0]+"/decision",
			map[string]any{"user_id": "first-approver", "approve": true}, http.StatusOK)
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+ids[1]+"/decision",
			map[string]any{"user_id": "second-approver", "approve": true}, http.StatusForbidden)
	})

	t.Run("two requests opened before the first approval: the same approver decides both", func(t *testing.T) {
		k3, token3 := r.ap.otherAgent(t)
		var ids []string
		for range 2 {
			ids = append(ids, pendingID(t, r.person(t, k3, token3, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)))
		}
		for _, id := range ids {
			r.call(t, http.MethodPost, "/aauth/person-server/pending/"+id+"/decision",
				map[string]any{"user_id": "same-approver", "approve": true}, http.StatusOK)
			assert.Equal(t, http.StatusOK, r.poll(t, k3, token3, id).status)
		}
	})

	t.Run("once bound, nobody else may deny the agent's other open requests", func(t *testing.T) {
		k4, token4 := r.ap.otherAgent(t)
		first := pendingID(t, r.person(t, k4, token4, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`))
		second := pendingID(t, r.person(t, k4, token4, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`))
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+first+"/decision",
			map[string]any{"user_id": "its-person", "approve": true}, http.StatusOK)
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+second+"/decision",
			map[string]any{"user_id": "someone-else", "approve": false}, http.StatusForbidden)
		assert.Equal(t, http.StatusAccepted, r.poll(t, k4, token4, second).status, "still waiting on its person")
	})

	t.Run("its Agent Provider revokes an agent token: refused, and its person tokens revoked", func(t *testing.T) {
		k4, token4 := r.ap.enroll(t) // the agent bound above: no prompt once approved
		resource := "https://" + uid("res") + ".example"
		id := pendingID(t, r.person(t, k4, token4, resource, `,"capabilities":["interaction"]`))
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+id+"/decision", map[string]any{"user_id": owner, "approve": true}, http.StatusOK)
		got := r.poll(t, k4, token4, id)
		require.Equal(t, http.StatusOK, got.status, "body=%v", got.body)
		personJTI := decodeJWTPayload(t, got.body["person_token"].(string))["jti"].(string)

		// Revoked at the Agent Provider, whose worker tells this Person
		// Server, signing as itself.
		r.ap.revokeAgentToken(t, token4)
		n, err := r.ap.f.srv.RunAAuthPersonServerRevocationsOnce(ctx)
		require.NoError(t, err)
		require.Equal(t, 1, n, "the revocation reached the Person Server")

		// A resource with no remembered approval: refused before anything
		// is asked or issued.
		res := r.person(t, k4, token4, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "revoked_jwt")
		var revoked bool
		require.NoError(t, testDB.NewRaw(`SELECT is_revoked FROM issued_credentials WHERE jti = ?`, personJTI).Scan(ctx, &revoked))
		assert.True(t, revoked, "the person token issued under it is revoked")
	})

	t.Run("refused: a revocation from an Agent Provider it does not trust", func(t *testing.T) {
		req, err := http.NewRequest(http.MethodPost, r.ps.URL+"/ps/revoke", strings.NewReader(`{"jti":"x","exp":9999999999}`))
		require.NoError(t, err)
		req.Host = remotePSHost
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("Signature-Key", `sig=jwks_uri;id="https://stranger.example";dwk="aauth-agent.json";kid="k"`)
		res := r.ap.do(t, req)
		assert.Equal(t, http.StatusForbidden, res.status)
		assert.Equal(t, "unsupported_iss", res.body["error"])
	})

	t.Run("an unsigned revocation naming a trusted provider spends none of its budget", func(t *testing.T) {
		counted := func() int {
			var n int
			require.NoError(t, testDB.NewRaw(`SELECT coalesce(sum(count), 0) FROM aauth_ps_rate_limits WHERE key = ?`, "revoke:"+federationIssuer).Scan(ctx, &n))
			return n
		}
		before := counted()
		for range 3 {
			req, err := http.NewRequest(http.MethodPost, r.ps.URL+"/ps/revoke", strings.NewReader(`{"jti":"x","exp":9999999999}`))
			require.NoError(t, err)
			req.Host = remotePSHost
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Signature-Key", `sig=jwks_uri;id="`+federationIssuer+`";dwk="aauth-agent.json";kid="k"`)
			assert.Equal(t, http.StatusUnauthorized, r.ap.do(t, req).status, "refused at the signature")
		}
		assert.Equal(t, before, counted(), "nothing counted against the provider")
	})

	t.Run("an inventoried agent is adopted with no person, then bound to its first approver", func(t *testing.T) {
		k5, token5 := r.ap.otherAgent(t)
		sub := decodeJWTPayload(t, token5)["sub"].(string)
		// An inventory sync found it first (discovered, no owner), and the
		// deployer bound its agent identifier under the row: the binding
		// starts disabled, as for any identity not yet active.
		ingested := r.call(t, http.MethodPost, "/identities/discovered", map[string]any{
			"external_id": uid("inv-agent"), "origin": "inventory", "name": "Inventoried remote agent",
		}, http.StatusOK)["identity"].(map[string]any)
		require.Equal(t, "discovered", ingested["status"])
		binding := r.call(t, http.MethodPost, "/external-issuers/"+r.rowID+"/bindings",
			map[string]any{"subject_key": sub, "identity_id": ingested["id"]}, http.StatusCreated)
		require.Equal(t, false, binding["enabled"])

		id := pendingID(t, r.person(t, k5, token5, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`))
		r.call(t, http.MethodPost, "/aauth/person-server/pending/"+id+"/decision",
			map[string]any{"user_id": "inventory-approver", "approve": true}, http.StatusOK)
		assert.Equal(t, http.StatusOK, r.poll(t, k5, token5, id).status)

		var status, owner string
		require.NoError(t, testDB.NewRaw(`SELECT status, owner_user_id FROM identities WHERE id = ?`, ingested["id"]).Scan(ctx, &status, &owner))
		assert.Equal(t, "active", status, "adopted on its first call")
		assert.Equal(t, "inventory-approver", owner, "and bound to its first approver")
	})

	t.Run("a disabled row is refused at once, whatever keys are cached", func(t *testing.T) {
		r.call(t, http.MethodPatch, "/external-issuers/"+r.rowID, map[string]any{"enabled": false}, http.StatusOK)
		defer r.call(t, http.MethodPatch, "/external-issuers/"+r.rowID, map[string]any{"enabled": true}, http.StatusOK)
		before := r.apFetchs.Load()
		res := r.person(t, k, token, "https://"+uid("res")+".example")
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "invalid_jwt")
		assert.Equal(t, before, r.apFetchs.Load(), "an untrusted issuer costs no fetch")
	})

	t.Run("refused: a second tenant while this one adopts the provider's agents", func(t *testing.T) {
		other := newTITenant(t)
		status, out := callJSON(t, r.ps.URL, http.MethodPost, "/external-issuers", map[string]any{
			"kind": "aauth_agent_provider", "issuer": federationIssuer, "enabled": true,
		}, other.headers)
		assert.Equal(t, http.StatusConflict, status, "%v", out)
	})

	t.Run("refused: a calling identity may not write the row", func(t *testing.T) {
		caller := map[string]string{testCallerIdentityIDHeader: "some-identity"}
		maps.Copy(caller, r.tn.headers)
		status, _ := callJSON(t, r.ps.URL, http.MethodPatch, "/external-issuers/"+r.rowID, map[string]any{"display_name": "x"}, caller)
		assert.Equal(t, http.StatusForbidden, status)
	})
}

// TestAAuthPersonServerMigration applies migration 082's down and up scripts
// inside a transaction that is rolled back: down must undo every change,
// with an Agent Provider row and its bindings present, and up redo them.
func TestAAuthPersonServerMigration(t *testing.T) {
	r := newRemotePS(t)
	k, token := r.ap.enroll(t) // first contact binds the agent under the row
	pendingID(t, r.person(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`))
	ctx := context.Background()
	const name = "082_aauth_person_server"
	up, err := fs.ReadFile(zeroid.MigrationFiles(), name+".up.sql")
	require.NoError(t, err)
	down, err := fs.ReadFile(zeroid.MigrationFiles(), name+".down.sql")
	require.NoError(t, err)
	tx, err := testDB.BeginTx(ctx, &sql.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	tableCount := func() int {
		var n int
		require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM information_schema.tables
			WHERE table_name IN ('aauth_ps_pending', 'aauth_ps_consents')`).Scan(&n))
		return n
	}
	require.Equal(t, 2, tableCount())
	_, err = tx.ExecContext(ctx, string(down))
	require.NoError(t, err)
	assert.Equal(t, 0, tableCount())
	var kinds int
	require.NoError(t, tx.QueryRowContext(ctx, `SELECT count(*) FROM external_issuers WHERE kind = 'aauth_agent_provider'`).Scan(&kinds))
	assert.Zero(t, kinds)
	_, err = tx.ExecContext(ctx, string(up))
	require.NoError(t, err)
	assert.Equal(t, 2, tableCount())
}

// TestAAuthPersonServerSharedAgentProvider: two tenants trust one remote
// Agent Provider, both with first contact off; each agent belongs to the
// tenant whose binding names it.
func TestAAuthPersonServerSharedAgentProvider(t *testing.T) {
	off := map[string]any{"first_contact": "off", "first_contact_project_id": "", "first_contact_credential_policy_id": ""}
	r := newRemotePS(t, off) // tenant one
	two := newTITenant(t)
	callTwo := func(t *testing.T, method, path string, body any, want int) map[string]any {
		t.Helper()
		status, out := callJSON(t, r.ps.URL, method, path, body, two.headers)
		require.Equal(t, want, status, "%s %s: %v", method, path, out)
		return out
	}
	rowTwo := callTwo(t, http.MethodPost, "/external-issuers", map[string]any{
		"kind": "aauth_agent_provider", "issuer": federationIssuer, "enabled": true,
	}, http.StatusCreated)["id"].(string)
	t.Cleanup(func() { _, _ = callJSON(t, r.ps.URL, http.MethodDelete, "/external-issuers/"+rowTwo, nil, two.headers) })
	twoIdentity := func(t *testing.T) any {
		return callTwo(t, http.MethodPost, "/identities", map[string]any{
			"external_id": uid("remote-agent"), "identity_type": "agent", "trust_level": "unverified", "owner_user_id": "tenant-two-person",
		}, http.StatusCreated)["id"]
	}
	ask := func(t *testing.T, k agentKey, token string) apResponse {
		return r.person(t, k, token, "https://"+uid("res")+".example", `,"capabilities":["interaction"]`)
	}

	k, token := r.ap.enroll(t)
	sub := decodeJWTPayload(t, token)["sub"].(string)
	// Tenant one binds the agent to one of its identities.
	identity := r.call(t, http.MethodPost, "/identities", map[string]any{
		"external_id": uid("remote-agent"), "identity_type": "agent", "trust_level": "unverified",
		"owner_user_id": "tenant-one-person", "credential_policy_id": r.policyID,
	}, http.StatusCreated)
	r.call(t, http.MethodPost, "/external-issuers/"+r.rowID+"/bindings",
		map[string]any{"subject_key": sub, "identity_id": identity["id"]}, http.StatusCreated)

	t.Run("refused: the other tenant binding the same agent", func(t *testing.T) {
		out := callTwo(t, http.MethodPost, "/external-issuers/"+rowTwo+"/bindings",
			map[string]any{"subject_key": sub, "identity_id": twoIdentity(t)}, http.StatusConflict)
		assert.Equal(t, "binding_held_elsewhere", out["code"])
	})

	t.Run("refused: first contact on while another tenant holds the provider", func(t *testing.T) {
		callTwo(t, http.MethodPatch, "/external-issuers/"+rowTwo, map[string]any{"first_contact": "discover", "first_contact_project_id": two.project}, http.StatusConflict)
	})

	t.Run("the agent belongs to the tenant that bound it", func(t *testing.T) {
		res := ask(t, k, token)
		id := pendingID(t, res)
		view := r.call(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, http.StatusOK)
		assert.Equal(t, identity["id"], view["agent_identity_id"])
		assert.Equal(t, "tenant-one-person", view["person_user_id"])
		callTwo(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, http.StatusNotFound)
	})

	t.Run("another tenant's disabled binding changes nothing", func(t *testing.T) {
		callTwo(t, http.MethodPost, "/external-issuers/"+rowTwo+"/bindings",
			map[string]any{"subject_key": sub, "identity_id": twoIdentity(t), "enabled": false}, http.StatusCreated)
		id := pendingID(t, ask(t, k, token))
		assert.Equal(t, identity["id"], r.call(t, http.MethodGet, "/aauth/person-server/pending/"+id, nil, http.StatusOK)["agent_identity_id"])
	})

	t.Run("revocation still reaches the Person Server", func(t *testing.T) {
		k2, token2 := r.ap.enroll(t)
		r.ap.revokeAgentToken(t, token2)
		n, err := r.ap.f.srv.RunAAuthPersonServerRevocationsOnce(context.Background())
		require.NoError(t, err)
		require.Equal(t, 1, n)
		res := ask(t, k2, token2)
		assert.Contains(t, res.headers.Get("Signature-Error"), "revoked_jwt", "body=%v", res.body)
	})

	t.Run("an agent no tenant has bound is refused before its keys are fetched", func(t *testing.T) {
		k3, token3 := r.ap.otherAgent(t)
		before := r.apFetchs.Load()
		res := ask(t, k3, token3)
		assert.Equal(t, http.StatusUnauthorized, res.status, "body=%v", res.body)
		assert.Contains(t, res.headers.Get("Signature-Error"), "invalid_jwt")
		assert.Equal(t, before, r.apFetchs.Load())
	})

	t.Run("disabling the tenant's row refuses its agents; they don't fall through", func(t *testing.T) {
		r.call(t, http.MethodPatch, "/external-issuers/"+r.rowID, map[string]any{"enabled": false}, http.StatusOK)
		res := ask(t, k, token)
		assert.Equal(t, http.StatusForbidden, res.status, "body=%v", res.body)
		assert.Equal(t, "access_denied", res.body["error"])
	})
}
