// Discovered agents across an account (ADR 0009 Amendment 2,
// highflame-architecture#503): the account-wide reconcile, one discovered row
// per agent, adopt-into-project, dismiss back to a project, relocate, locate,
// and the account-wide prune / release / purge.

package integration_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
	"github.com/highflame-ai/zeroid/migrations"
)

// inboxTenant is an account with an inbox project (where the deployer keeps
// unadopted agents) and two user projects.
type inboxTenant struct {
	account, inbox, a, b string
}

func newInboxTenant(t *testing.T) inboxTenant {
	t.Helper()
	return inboxTenant{account: uid("inbox-acct"), inbox: uid("inbox"), a: uid("proj-a"), b: uid("proj-b")}
}

func (tn inboxTenant) headers(project string) map[string]string {
	return map[string]string{"X-Account-ID": tn.account, "X-Project-ID": project, "X-User-ID": "admin@" + tn.account}
}

// ingest posts one discovered agent naming project and requires 200.
func (tn inboxTenant) ingest(t *testing.T, project, ext string, extra map[string]any) map[string]any {
	t.Helper()
	body := map[string]any{"external_id": ext, "origin": "okta", "source_id": "conn-1"}
	for k, v := range extra {
		body[k] = v
	}
	resp := post(t, adminPath("/identities/discovered"), body, tn.headers(project))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)
}

// call posts body to path with project's headers and returns status and body.
func (tn inboxTenant) call(t *testing.T, project, path string, body any) (int, map[string]any) {
	t.Helper()
	resp := post(t, adminPath(path), body, tn.headers(project))
	defer func() { _ = resp.Body.Close() }()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

func (tn inboxTenant) adoptInto(t *testing.T, from, id string, body map[string]any) (int, map[string]any) {
	t.Helper()
	return tn.call(t, from, "/identities/"+id+"/adopt-into-project", body)
}

// agentRows returns every identity of the account with external_id ext, as
// stored.
func agentRows(t *testing.T, account, ext string) []*domain.Identity {
	t.Helper()
	var rows []*domain.Identity
	require.NoError(t, testDB.NewSelect().Model(&rows).
		Where("account_id = ?", account).Where("external_id = ?", ext).
		OrderExpr("created_at, id").Scan(context.Background()))
	return rows
}

func onlyRow(t *testing.T, account, ext string) *domain.Identity {
	t.Helper()
	rows := agentRows(t, account, ext)
	require.Len(t, rows, 1)
	return rows[0]
}

// cloneInto copies the stored identity id into project with status, as the
// rows that exist on prod before the inbox: the same agent in several
// projects of one account. A pending or active copy gets an owner and
// adopted_at.
func cloneInto(t *testing.T, id, project string, status domain.IdentityStatus) *domain.Identity {
	t.Helper()
	ctx := context.Background()
	src := &domain.Identity{}
	require.NoError(t, testDB.NewSelect().Model(src).Where("id = ?", id).Scan(ctx))
	c := *src
	c.ID = newUUID(t)
	c.ProjectID = project
	uri, err := domain.BuildWIMSEURI(testWIMSE, c.AccountID, project, c.IdentityType, c.ExternalID)
	require.NoError(t, err)
	c.WIMSEURI = uri
	c.Status = status
	c.CredentialPolicyID = ""
	c.CreatedAt = time.Now()
	c.UpdatedAt = time.Now()
	if status != domain.IdentityStatusDiscovered {
		c.OwnerUserID = "user-owner"
		at := time.Now()
		c.AdoptedAt = &at
	}
	_, err = testDB.NewInsert().Model(&c).Exec(ctx)
	require.NoError(t, err)
	return &c
}

func newUUID(t *testing.T) string {
	t.Helper()
	var id string
	require.NoError(t, testDB.NewRaw("SELECT gen_random_uuid()::text").Scan(context.Background(), &id))
	return id
}

// auditActions returns the application-written audit rows of an identity.
func auditActions(t *testing.T, identityID, action string) []map[string]any {
	t.Helper()
	var docs []json.RawMessage
	require.NoError(t, testDB.NewSelect().Table("identity_audit_logs").Column("new_data").
		Where("identity_id = ?", identityID).Where("action = ?", action).OrderExpr("seq").
		Scan(context.Background(), &docs))
	out := []map[string]any{}
	for _, d := range docs {
		var m map[string]any
		require.NoError(t, json.Unmarshal(d, &m))
		out = append(out, m)
	}
	return out
}

func defaultPolicyID(t *testing.T, account, project string) string {
	t.Helper()
	var id string
	err := testDB.NewSelect().Table("credential_policies").Column("id").
		Where("account_id = ? AND project_id = ? AND name = ?", account, project, domain.DefaultPolicyName).
		Scan(context.Background(), &id)
	require.NoError(t, err)
	return id
}

// ── (a) Account-wide reconcile ────────────────────────────────────────────────

func TestDiscoveryInbox_ReconcileAcrossAccount(t *testing.T) {
	t.Run("a discovered agent is refreshed where it is, whatever project the ingest names", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		first := tn.ingest(t, tn.inbox, ext, map[string]any{"name": "v1"})
		require.Equal(t, true, first["created"])
		id := first["identity"].(map[string]any)["id"]

		// An older Discovery that still names its old target project.
		again := tn.ingest(t, tn.a, ext, map[string]any{"name": "v2"})
		assert.Equal(t, false, again["created"])
		got := again["identity"].(map[string]any)
		assert.Equal(t, id, got["id"])
		assert.Equal(t, tn.inbox, got["project_id"], "the row stays where it is")

		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, "v2", row.Name)
		assert.Equal(t, tn.inbox, row.ProjectID)
	})

	t.Run("an agent adopted in a project is refreshed and the inbox gets no row (INV-DSC-004)", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, _ := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "user-1"})
		require.Equal(t, http.StatusOK, status)

		out := tn.ingest(t, tn.inbox, ext, map[string]any{"name": "renamed"})
		assert.Equal(t, false, out["created"])
		got := out["identity"].(map[string]any)
		assert.Equal(t, id, got["id"])
		assert.Equal(t, "pending", got["status"], "status never changes on reconcile")
		assert.Equal(t, tn.a, got["project_id"])

		status, batch := tn.call(t, tn.inbox, "/identities/discovered/batch", map[string]any{
			"agents": []map[string]any{{"external_id": ext, "origin": "okta", "name": "batched"}},
		})
		require.Equal(t, http.StatusOK, status)
		assert.EqualValues(t, 0, batch["created"])
		assert.EqualValues(t, 1, batch["reconciled"], "the agent is counted once, reconciled")

		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, "batched", row.Name)
		assert.Equal(t, tn.a, row.ProjectID)
	})

	t.Run("prod shape: adopted in two projects, both refreshed, latest adoption returned", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		resp := post(t, adminPath("/identities/"+id+"/adopt"), map[string]any{"owner_user_id": "user-1"}, tn.headers(tn.a))
		require.Equal(t, http.StatusOK, resp.StatusCode)
		_ = resp.Body.Close()
		time.Sleep(10 * time.Millisecond)
		second := cloneInto(t, id, tn.b, domain.IdentityStatusActive)

		out := tn.ingest(t, tn.inbox, ext, map[string]any{"name": "both"})
		assert.Equal(t, false, out["created"])
		assert.Equal(t, second.ID, out["identity"].(map[string]any)["id"], "the latest adoption is returned")

		rows := agentRows(t, tn.account, ext)
		require.Len(t, rows, 2, "nothing is created in the inbox")
		for _, r := range rows {
			assert.Equal(t, "both", r.Name)
			assert.NotEqual(t, tn.inbox, r.ProjectID)
		}
	})

	t.Run("prod shape: discovered in one project and adopted in another, both refreshed", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		discovered := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		adopted := cloneInto(t, discovered, tn.b, domain.IdentityStatusPending)

		out := tn.ingest(t, tn.inbox, ext, map[string]any{"name": "fresh"})
		assert.Equal(t, false, out["created"])
		assert.Equal(t, adopted.ID, out["identity"].(map[string]any)["id"])
		rows := agentRows(t, tn.account, ext)
		require.Len(t, rows, 2)
		for _, r := range rows {
			assert.Equal(t, "fresh", r.Name)
		}
	})

	t.Run("re-syncing a still-discovered agent twice leaves exactly one row", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		tn.ingest(t, tn.inbox, ext, nil)
		tn.ingest(t, tn.inbox, ext, nil)
		tn.ingest(t, tn.a, ext, nil)
		assert.Len(t, agentRows(t, tn.account, ext), 1)
	})

	t.Run("a dismissed agent stays deactivated across the account", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, _ := tn.call(t, tn.inbox, "/identities/"+id+"/dismiss", nil)
		require.Equal(t, http.StatusOK, status)
		out := tn.ingest(t, tn.a, ext, nil)
		assert.Equal(t, false, out["created"])
		assert.Equal(t, "deactivated", out["identity"].(map[string]any)["status"])
		assert.Len(t, agentRows(t, tn.account, ext), 1)
	})

	t.Run("the key includes origin: another origin's row elsewhere is not the agent", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		tn.ingest(t, tn.a, ext, map[string]any{"origin": "entra"})
		out := tn.ingest(t, tn.inbox, ext, nil)
		assert.Equal(t, true, out["created"])
		assert.Len(t, agentRows(t, tn.account, ext), 2)
	})

	t.Run("a native identity never matches; its collision is refused only in its own project", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		resp := post(t, adminPath("/identities"), map[string]any{"external_id": ext, "name": "native", "owner_user_id": "u"}, tn.headers(tn.a))
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		_ = resp.Body.Close()

		out := tn.ingest(t, tn.inbox, ext, nil)
		assert.Equal(t, true, out["created"], "a native row elsewhere is never reconciled")
		status, _ := tn.call(t, tn.a, "/identities/discovered", map[string]any{"external_id": ext, "origin": "entra"})
		assert.Equal(t, http.StatusConflict, status, "the native collision stays a 409 inside its project")
	})

	t.Run("another account is never reached", func(t *testing.T) {
		tn, other := newInboxTenant(t), newInboxTenant(t)
		ext := uid("agent")
		tn.ingest(t, tn.inbox, ext, nil)
		out := other.ingest(t, other.inbox, ext, nil)
		assert.Equal(t, true, out["created"])
		assert.Len(t, agentRows(t, tn.account, ext), 1)
		assert.Len(t, agentRows(t, other.account, ext), 1)
	})
}

// ── (b) One discovered row per agent ─────────────────────────────────────────

func TestDiscoveryInbox_PartialUniqueIndex(t *testing.T) {
	tn := newInboxTenant(t)
	ext := uid("agent")
	id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	src := &domain.Identity{}
	require.NoError(t, testDB.NewSelect().Model(src).Where("id = ?", id).Scan(context.Background()))
	dup := *src
	dup.ID = newUUID(t)
	dup.ProjectID = tn.a
	dup.WIMSEURI = strings.Replace(src.WIMSEURI, "/"+tn.inbox+"/", "/"+tn.a+"/", 1)
	_, err := testDB.NewInsert().Model(&dup).Exec(context.Background())
	require.Error(t, err, "a second discovered row of the agent in another project is refused")
	assert.Contains(t, err.Error(), "identities_discovered_account_origin_external_uq")

	// A row of the agent that is not discovered is allowed: adoptions in
	// several projects stay valid.
	cloneInto(t, id, tn.a, domain.IdentityStatusPending)
}

// ── (c) Adopt into a project ─────────────────────────────────────────────────

func TestDiscoveryInbox_AdoptIntoProject(t *testing.T) {
	t.Run("moves, rebuilds the WIMSE URI, takes the target's default policy and adopts", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		before := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)
		id := before["id"].(string)

		status, got := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "user-1"})
		require.Equal(t, http.StatusOK, status, "%v", got)
		assert.Equal(t, id, got["id"])
		assert.Equal(t, tn.account, got["account_id"], "account_id never changes")
		assert.Equal(t, tn.a, got["project_id"])
		assert.Equal(t, fmt.Sprintf("spiffe://%s/%s/%s/agent/%s", testWIMSE, tn.account, tn.a, ext), got["wimse_uri"])
		assert.Equal(t, "pending", got["status"])
		assert.Equal(t, "user-1", got["owner_user_id"])
		assert.NotEmpty(t, got["adopted_at"])
		assert.Equal(t, defaultPolicyID(t, tn.account, tn.a), got["credential_policy_id"])
		assert.Equal(t, "okta", got["origin"])
		assert.Equal(t, "conn-1", got["source_id"], "source_id is kept")

		resp := get(t, adminPath("/identities/"+id), tn.headers(tn.inbox))
		assert.Equal(t, http.StatusNotFound, resp.StatusCode, "no longer in the inbox")
		_ = resp.Body.Close()
		resp = get(t, adminPath("/identities?status=pending&search="+ext), tn.headers(tn.a))
		require.Equal(t, http.StatusOK, resp.StatusCode)
		assert.Len(t, decode(t, resp)["identities"], 1, "listed in the target project")

		audits := auditActions(t, id, "identity.adopted")
		require.Len(t, audits, 1)
		assert.Equal(t, tn.inbox, audits[0]["from_project_id"])
		assert.Equal(t, tn.a, audits[0]["to_project_id"])
		assert.Equal(t, "user-1", audits[0]["owner_user_id"])
	})

	t.Run("with a credential policy of the target", func(t *testing.T) {
		tn := newInboxTenant(t)
		policyID := createRichCredentialPolicy(t, map[string]any{"name": uid("p"), "max_ttl_seconds": 600, "allowed_grant_types": []string{"client_credentials"}}, tn.headers(tn.a))
		id := tn.ingest(t, tn.inbox, uid("agent"), nil)["identity"].(map[string]any)["id"].(string)
		status, got := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u", "credential_policy_id": policyID})
		require.Equal(t, http.StatusOK, status, "%v", got)
		assert.Equal(t, policyID, got["credential_policy_id"])
	})

	t.Run("refusals carry their codes and change nothing", func(t *testing.T) {
		tn := newInboxTenant(t)
		ingest := func() (string, string) {
			ext := uid("agent")
			return tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string), ext
		}
		id, ext := ingest()
		otherPolicy := createRichCredentialPolicy(t, map[string]any{"name": uid("p"), "max_ttl_seconds": 600, "allowed_grant_types": []string{"client_credentials"}}, tn.headers(tn.b))
		inactive := createRichCredentialPolicy(t, map[string]any{"name": uid("p"), "max_ttl_seconds": 600, "allowed_grant_types": []string{"client_credentials"}}, tn.headers(tn.a))
		_, err := testDB.NewUpdate().Table("credential_policies").Set("is_active = false").Where("id = ?", inactive).Exec(context.Background())
		require.NoError(t, err)

		for name, tc := range map[string]struct {
			body   map[string]any
			status int
			code   string
		}{
			"missing project_id":             {map[string]any{"owner_user_id": "u"}, 400, "invalid_field"},
			"the same project":               {map[string]any{"project_id": tn.inbox, "owner_user_id": "u"}, 400, "invalid_field"},
			"a project id that is no path":   {map[string]any{"project_id": "a/b", "owner_user_id": "u"}, 400, "invalid_field"},
			"missing owner":                  {map[string]any{"project_id": tn.a}, 400, "invalid_field"},
			"a policy of another project":    {map[string]any{"project_id": tn.a, "owner_user_id": "u", "credential_policy_id": otherPolicy}, 400, "credential_policy_not_found"},
			"an inactive policy":             {map[string]any{"project_id": tn.a, "owner_user_id": "u", "credential_policy_id": inactive}, 400, "credential_policy_not_found"},
			"a policy id that is no uuid":    {map[string]any{"project_id": tn.a, "owner_user_id": "u", "credential_policy_id": "nope"}, 400, "credential_policy_not_found"},
			"a policy id that names nothing": {map[string]any{"project_id": tn.a, "owner_user_id": "u", "credential_policy_id": newUUID(t)}, 400, "credential_policy_not_found"},
		} {
			t.Run(name, func(t *testing.T) {
				status, body := tn.adoptInto(t, tn.inbox, id, tc.body)
				assert.Equal(t, tc.status, status, "%v", body)
				assert.Equal(t, tc.code, body["code"])
				row := onlyRow(t, tn.account, ext)
				assert.Equal(t, domain.IdentityStatusDiscovered, row.Status)
				assert.Equal(t, tn.inbox, row.ProjectID)
			})
		}

		t.Run("404 outside the tenant", func(t *testing.T) {
			status, body := tn.adoptInto(t, tn.a, id, map[string]any{"project_id": tn.b, "owner_user_id": "u"})
			assert.Equal(t, http.StatusNotFound, status, "%v", body)
			other := newInboxTenant(t)
			status, _ = other.adoptInto(t, tn.inbox, id, map[string]any{"project_id": other.a, "owner_user_id": "u"})
			assert.Equal(t, http.StatusNotFound, status, "another account's identity is not found")
			assert.Equal(t, tn.inbox, onlyRow(t, tn.account, ext).ProjectID)
		})

		t.Run("409 identity_not_discovered", func(t *testing.T) {
			pid, _ := ingest()
			resp := post(t, adminPath("/identities/"+pid+"/adopt"), map[string]any{"owner_user_id": "u"}, tn.headers(tn.inbox))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()
			status, body := tn.adoptInto(t, tn.inbox, pid, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
			assert.Equal(t, http.StatusConflict, status)
			assert.Equal(t, "identity_not_discovered", body["code"])
		})

		t.Run("409 identity_has_credentials", func(t *testing.T) {
			cid, cext := ingest()
			_, err := testDB.NewRaw("INSERT INTO oauth_clients (client_id, name, identity_id) VALUES (?, 'linked', ?)", uid("client"), cid).Exec(context.Background())
			require.NoError(t, err)
			status, body := tn.adoptInto(t, tn.inbox, cid, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
			assert.Equal(t, http.StatusConflict, status)
			assert.Equal(t, "identity_has_credentials", body["code"])
			assert.Equal(t, tn.inbox, onlyRow(t, tn.account, cext).ProjectID)
		})

		t.Run("409 identity_has_relatives", func(t *testing.T) {
			rid, _ := ingest()
			_, err := testDB.NewUpdate().Table("identities").Set("parent_identity_id = ?", newUUID(t)).Where("id = ?", rid).Exec(context.Background())
			require.NoError(t, err)
			status, body := tn.adoptInto(t, tn.inbox, rid, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
			assert.Equal(t, http.StatusConflict, status)
			assert.Equal(t, "identity_has_relatives", body["code"])

			parent, _ := ingest()
			child, _ := ingest()
			_, err = testDB.NewUpdate().Table("identities").Set("parent_identity_id = ?", parent).Where("id = ?", child).Exec(context.Background())
			require.NoError(t, err)
			status, body = tn.adoptInto(t, tn.inbox, parent, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
			assert.Equal(t, http.StatusConflict, status, "a parent is not moved either")
			assert.Equal(t, "identity_has_relatives", body["code"])
		})

		t.Run("409 external_id_taken", func(t *testing.T) {
			tid, text := ingest()
			resp := post(t, adminPath("/identities"), map[string]any{"external_id": text, "name": "native", "owner_user_id": "u"}, tn.headers(tn.a))
			require.Equal(t, http.StatusCreated, resp.StatusCode)
			_ = resp.Body.Close()
			status, body := tn.adoptInto(t, tn.inbox, tid, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
			assert.Equal(t, http.StatusConflict, status)
			assert.Equal(t, "external_id_taken", body["code"])
		})

		t.Run("a refused request creates no default policy in the target", func(t *testing.T) {
			pid, _ := ingest()
			resp := post(t, adminPath("/identities/"+pid+"/adopt"), map[string]any{"owner_user_id": "u"}, tn.headers(tn.inbox))
			require.Equal(t, http.StatusOK, resp.StatusCode)
			_ = resp.Body.Close()
			for name, tc := range map[string]struct {
				id     string
				status int
			}{
				"an identity that is not there": {newUUID(t), http.StatusNotFound},
				"an identity not discovered":    {pid, http.StatusConflict},
			} {
				fresh := uid("fresh")
				status, body := tn.adoptInto(t, tn.inbox, tc.id, map[string]any{"project_id": fresh, "owner_user_id": "u"})
				assert.Equal(t, tc.status, status, "%s: %v", name, body)
				n, err := testDB.NewSelect().Table("credential_policies").
					Where("account_id = ? AND project_id = ?", tn.account, fresh).Count(context.Background())
				require.NoError(t, err)
				assert.Zero(t, n, "%s: nothing is created in the target", name)
			}
		})

		t.Run("a calling identity may not move identities", func(t *testing.T) {
			h := tn.headers(tn.inbox)
			h[testCallerIdentityIDHeader] = newUUID(t)
			for path, body := range map[string]any{
				"/identities/" + id + "/adopt-into-project": map[string]any{"project_id": tn.a, "owner_user_id": "u"},
				"/identities/discovered/relocate":           map[string]any{},
				"/identities/discovered/locate":             map[string]any{"origin": "okta", "external_ids": []string{ext}},
			} {
				resp := post(t, adminPath(path), body, h)
				out := decode(t, resp)
				assert.Equal(t, http.StatusForbidden, resp.StatusCode, path)
				assert.Equal(t, "caller_identity_not_allowed", out["code"], path)
			}
		})
	})
}

// TestDiscoveryInbox_AdoptRacesReconcile runs connector syncs of an agent
// while it is adopted into a project: whatever the interleaving, the account
// ends with the one adopted row, in the target, and no discovered copy.
func TestDiscoveryInbox_AdoptRacesReconcile(t *testing.T) {
	for i := 0; i < 5; i++ {
		tn := newInboxTenant(t)
		ext := uid("race")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)

		var wg sync.WaitGroup
		statuses := make(chan int, 32)
		send := func(path string, body any) {
			defer wg.Done()
			raw, _ := json.Marshal(body)
			req, _ := http.NewRequest(http.MethodPost, testServer.URL+adminPath(path), bytes.NewReader(raw))
			req.Header.Set("Content-Type", "application/json")
			for k, v := range tn.headers(tn.inbox) {
				req.Header.Set(k, v)
			}
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				statuses <- -1
				return
			}
			_ = resp.Body.Close()
			statuses <- resp.StatusCode
		}
		for j := 0; j < 8; j++ {
			wg.Add(1)
			go send("/identities/discovered", map[string]any{"external_id": ext, "origin": "okta", "name": fmt.Sprintf("sync-%d", j)})
		}
		wg.Add(1)
		go send("/identities/"+id+"/adopt-into-project", map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		wg.Wait()
		close(statuses)
		for s := range statuses {
			assert.Equal(t, http.StatusOK, s, "every sync and the adoption succeed")
		}

		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, id, row.ID)
		assert.Equal(t, tn.a, row.ProjectID)
		assert.Equal(t, domain.IdentityStatusPending, row.Status)
	}
}

// ── (d) Dismiss back to a project ────────────────────────────────────────────

func TestDiscoveryInbox_DismissReturnsToProject(t *testing.T) {
	adopted := func(t *testing.T, tn inboxTenant) (string, string) {
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, _ := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		require.Equal(t, http.StatusOK, status)
		return id, ext
	}

	t.Run("a pending identity returns to the named project as discovered", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		status, got := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		require.Equal(t, http.StatusOK, status, "%v", got)
		assert.Equal(t, "discovered", got["status"])
		assert.Equal(t, tn.inbox, got["project_id"])
		assert.Equal(t, fmt.Sprintf("spiffe://%s/%s/%s/agent/%s", testWIMSE, tn.account, tn.inbox, ext), got["wimse_uri"])
		assert.Equal(t, "", got["owner_user_id"])
		assert.Nil(t, got["adopted_at"])
		assert.Equal(t, defaultPolicyID(t, tn.account, tn.inbox), got["credential_policy_id"])
		assert.Equal(t, tn.inbox, onlyRow(t, tn.account, ext).ProjectID)
		moves := auditActions(t, id, "identity.moved")
		require.Len(t, moves, 1)
		assert.Equal(t, tn.a, moves[0]["from_project_id"])
		assert.Equal(t, tn.inbox, moves[0]["to_project_id"])
	})

	t.Run("a discovered row of the agent with relatives is not merged", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		stale := cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
		_, err := testDB.NewUpdate().Table("identities").Set("parent_identity_id = ?", newUUID(t)).Where("id = ?", stale.ID).Exec(context.Background())
		require.NoError(t, err)
		status, body := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "identity_has_relatives", body["code"])
		assert.NotContains(t, body["detail"], stale.ID, "the refusal names no other row")
		assert.Len(t, agentRows(t, tn.account, ext), 2)
	})

	t.Run("without a body it reverts in place, as before", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		status, got := tn.call(t, tn.a, "/identities/"+id+"/dismiss", nil)
		require.Equal(t, http.StatusOK, status, "%v", got)
		assert.Equal(t, "discovered", got["status"])
		assert.Equal(t, tn.a, onlyRow(t, tn.account, ext).ProjectID)
	})

	t.Run("on a discovered identity the body is ignored and it is deactivated where it is", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, got := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		require.Equal(t, http.StatusOK, status, "%v", got)
		assert.Equal(t, "deactivated", got["status"])
		assert.Equal(t, tn.a, got["project_id"])
	})

	t.Run("a discovered row of the same agent is merged into the returning one", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		// Written before the inbox existed: the agent is also discovered in
		// the inbox, with a disabled binding.
		stale := cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
		issuerID := seedIssuer(t, context.Background(), testDB, tn.account)
		bind := func(identityID, subject string) {
			seedBinding(t, context.Background(), testDB, tn.account, issuerID, subject, identityID)
		}
		bind(stale.ID, "sub-moved")
		bind(stale.ID, "sub-shared")
		bind(id, "sub-shared")

		status, got := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		require.Equal(t, http.StatusOK, status, "%v", got)
		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, id, row.ID, "the returning row wins")
		assert.Equal(t, tn.inbox, row.ProjectID)
		merged := auditActions(t, stale.ID, "identity.merged")
		require.Len(t, merged, 1)
		assert.Equal(t, id, merged[0]["merged_into"])
		assert.Equal(t, tn.inbox, merged[0]["winner_project_id"], "names the project the winner ends in")

		var subjects []string
		require.NoError(t, testDB.NewSelect().Table("external_issuer_bindings").Column("subject_key").
			Where("identity_id = ? AND deleted_at IS NULL", id).OrderExpr("subject_key").Scan(context.Background(), &subjects))
		assert.Equal(t, []string{"sub-moved", "sub-shared"}, subjects, "the loser's binding moved, the duplicate went")
	})

	t.Run("a discovered row of another origin in the destination is never merged", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		other := cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
		_, err := testDB.NewUpdate().Table("identities").Set("origin = 'entra'").Where("id = ?", other.ID).Exec(context.Background())
		require.NoError(t, err)
		status, body := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		assert.Equal(t, http.StatusConflict, status, "%v", body)
		assert.Equal(t, "external_id_taken", body["code"])
		assert.Len(t, agentRows(t, tn.account, ext), 2, "nothing is merged")
		assert.Empty(t, auditActions(t, other.ID, "identity.merged"))
	})

	t.Run("the move preconditions apply", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, _ := adopted(t, tn)
		_, err := testDB.NewRaw("INSERT INTO oauth_clients (client_id, name, identity_id) VALUES (?, 'linked', ?)", uid("client"), id).Exec(context.Background())
		require.NoError(t, err)
		status, body := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "identity_has_credentials", body["code"])
	})
}

// ── (e) Relocate ─────────────────────────────────────────────────────────────

func TestDiscoveryInbox_Relocate(t *testing.T) {
	tn := newInboxTenant(t)
	ctx := context.Background()

	plainA := uid("plain")
	plainAID := tn.ingest(t, tn.a, plainA, nil)["identity"].(map[string]any)["id"].(string)
	plainB := uid("plain")
	tn.ingest(t, tn.b, plainB, nil)

	// Discovered in A, adopted in B: shadowed.
	shadow := uid("shadow")
	shadowID := tn.ingest(t, tn.a, shadow, nil)["identity"].(map[string]any)["id"].(string)
	adoptedCopy := cloneInto(t, shadowID, tn.b, domain.IdentityStatusActive)

	// The same external_id discovered under two origins in two projects: two
	// agents, never merged into one, and the destination holds one row per
	// external_id, so the group is skipped whole.
	cross := uid("cross")
	crossOkta := tn.ingest(t, tn.a, cross, nil)["identity"].(map[string]any)["id"].(string)
	seedBinding(t, ctx, testDB, tn.account, seedIssuer(t, ctx, testDB, tn.account), "okta-subject", crossOkta)
	time.Sleep(10 * time.Millisecond)
	crossEntra := tn.ingest(t, tn.b, cross, map[string]any{"origin": "entra"})["identity"].(map[string]any)["id"].(string)

	// A row holding a credential is skipped.
	held := uid("held")
	heldID := tn.ingest(t, tn.a, held, nil)["identity"].(map[string]any)["id"].(string)
	_, err := testDB.NewRaw("INSERT INTO oauth_clients (client_id, name, identity_id) VALUES (?, 'linked', ?)", uid("client"), heldID).Exec(ctx)
	require.NoError(t, err)

	// Already in the inbox: untouched.
	inInbox := uid("in-inbox")
	tn.ingest(t, tn.inbox, inInbox, nil)

	snapshot := func() map[string]string {
		out := map[string]string{}
		for _, ext := range []string{plainA, plainB, shadow, cross, held, inInbox} {
			for _, r := range agentRows(t, tn.account, ext) {
				out[r.ID] = r.ProjectID + "/" + string(r.Status)
			}
		}
		return out
	}
	before := snapshot()

	status, dry := tn.call(t, tn.inbox, "/identities/discovered/relocate", map[string]any{"dry_run": true})
	require.Equal(t, http.StatusOK, status, "%v", dry)
	assert.EqualValues(t, 2, dry["moved"], "plainA and plainB; the cross-origin group is skipped")
	assert.EqualValues(t, 0, dry["merged"])
	assert.EqualValues(t, 1, dry["superseded"])
	assert.EqualValues(t, 0, dry["remaining"])
	assert.Equal(t, before, snapshot(), "a dry run writes nothing")

	status, limited := tn.call(t, tn.inbox, "/identities/discovered/relocate", map[string]any{"limit": 1})
	require.Equal(t, http.StatusOK, status, "%v", limited)
	assert.Positive(t, limited["remaining"], "groups beyond the limit are left for the next call")

	for i := 0; i < 10; i++ {
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", map[string]any{})
		require.Equal(t, http.StatusOK, status, "%v", res)
		if res["remaining"].(float64) == 0 {
			break
		}
	}

	row := onlyRow(t, tn.account, plainA)
	assert.Equal(t, tn.inbox, row.ProjectID)
	assert.Equal(t, plainAID, row.ID)
	assert.Equal(t, domain.IdentityStatusDiscovered, row.Status)
	assert.Equal(t, fmt.Sprintf("spiffe://%s/%s/%s/agent/%s", testWIMSE, tn.account, tn.inbox, plainA), row.WIMSEURI)
	assert.Equal(t, defaultPolicyID(t, tn.account, tn.inbox), row.CredentialPolicyID)
	assert.Equal(t, tn.inbox, onlyRow(t, tn.account, plainB).ProjectID)

	shadowRows := agentRows(t, tn.account, shadow)
	require.Len(t, shadowRows, 1, "the shadowed discovered copy is deleted")
	assert.Equal(t, adoptedCopy.ID, shadowRows[0].ID)
	superseded := auditActions(t, shadowID, "identity.superseded")
	require.Len(t, superseded, 1)
	assert.Equal(t, []any{adoptedCopy.ID}, superseded[0]["superseded_by"])
	assert.Equal(t, "adopted_elsewhere", superseded[0]["reason"])
	assert.Equal(t, "admin@"+tn.account, superseded[0]["requested_by"])

	crossRows := agentRows(t, tn.account, cross)
	require.Len(t, crossRows, 2, "agents of different origins are never merged")
	where := map[string]string{}
	for _, r := range crossRows {
		where[r.ID] = r.ProjectID
	}
	assert.Equal(t, map[string]string{crossOkta: tn.a, crossEntra: tn.b}, where, "both stay where they are")
	assert.Empty(t, auditActions(t, crossOkta, "identity.merged"))
	assert.Empty(t, auditActions(t, crossEntra, "identity.merged"))
	n, err := testDB.NewSelect().Table("external_issuer_bindings").Where("identity_id = ?", crossOkta).Count(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "the okta agent keeps its binding")

	moves := auditActions(t, plainAID, "identity.moved")
	require.Len(t, moves, 1)
	assert.Equal(t, tn.a, moves[0]["from_project_id"])
	assert.Equal(t, tn.inbox, moves[0]["to_project_id"])
	assert.Equal(t, "admin@"+tn.account, moves[0]["requested_by"])

	assert.Equal(t, tn.a, onlyRow(t, tn.account, held).ProjectID, "a row holding a credential is never moved")

	status, again := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
	require.Equal(t, http.StatusOK, status)
	assert.EqualValues(t, 0, again["moved"])
	assert.EqualValues(t, 0, again["merged"])
	assert.EqualValues(t, 0, again["superseded"])
	assert.EqualValues(t, 0, again["remaining"])
	assert.ElementsMatch(t, []any{
		map[string]any{"id": heldID, "reason": "identity_has_credentials"},
		map[string]any{"id": crossOkta, "reason": "external_id_taken"},
		map[string]any{"id": crossEntra, "reason": "external_id_taken"},
	}, again["skipped"])

	t.Run("a discovered row of another origin in the destination is never merged", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("cross-dest")
		inDest := tn.ingest(t, tn.inbox, ext, map[string]any{"origin": "entra"})["identity"].(map[string]any)["id"].(string)
		outside := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.EqualValues(t, 0, res["moved"])
		assert.EqualValues(t, 0, res["merged"])
		assert.Equal(t, []any{map[string]any{"id": outside, "reason": "external_id_taken"}}, res["skipped"])
		assert.Len(t, agentRows(t, tn.account, ext), 2)
		_ = inDest
	})

	t.Run("limit is bounded", func(t *testing.T) {
		for _, limit := range []int{5000, -1} {
			status, body := tn.call(t, tn.inbox, "/identities/discovered/relocate", map[string]any{"limit": limit})
			assert.Equal(t, http.StatusBadRequest, status, "%v", body)
			assert.Equal(t, "invalid_field", body["code"])
		}
	})

	t.Run("a governed row in the destination blocks its external_id", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("blocked")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		resp := post(t, adminPath("/identities"), map[string]any{"external_id": ext, "name": "native", "owner_user_id": "u"}, tn.headers(tn.inbox))
		require.Equal(t, http.StatusCreated, resp.StatusCode)
		_ = resp.Body.Close()
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, []any{map[string]any{"id": id, "reason": "external_id_taken"}}, res["skipped"])
	})

	t.Run("a row shadowed only by a dismissal is superseded as dismissed", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("dismissed")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		dismissed := cloneInto(t, id, tn.b, domain.IdentityStatusDeactivated)
		_, err := testDB.NewUpdate().Table("identities").Set("adopted_at = NULL, owner_user_id = ''").
			Where("id = ?", dismissed.ID).Exec(context.Background())
		require.NoError(t, err)
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.EqualValues(t, 1, res["superseded"])
		superseded := auditActions(t, id, "identity.superseded")
		require.Len(t, superseded, 1)
		assert.Equal(t, "dismissed_elsewhere", superseded[0]["reason"])
		assert.Equal(t, []any{dismissed.ID}, superseded[0]["superseded_by"])
	})

	t.Run("a group a concurrent write wins is skipped, keeps its skips, counts as remaining, and the others still move", func(t *testing.T) {
		tn := newInboxTenant(t)
		ctx := context.Background()
		lostExt, wonExt := uid("lost"), uid("won")
		lost := tn.ingest(t, tn.a, lostExt, nil)["identity"].(map[string]any)["id"].(string)
		won := tn.ingest(t, tn.a, wonExt, nil)["identity"].(map[string]any)["id"].(string)
		// Another origin's row of the lost group holds a credential: skipped
		// anyway, and still listed when the group rolls back.
		held := tn.ingest(t, tn.b, lostExt, map[string]any{"origin": "entra"})["identity"].(map[string]any)["id"].(string)
		_, err := testDB.NewRaw("INSERT INTO oauth_clients (client_id, name, identity_id) VALUES (?, 'linked', ?)", uid("client"), held).Exec(ctx)
		require.NoError(t, err)
		// Stands in for a row with lostExt created in the destination after
		// the group was locked: the move of that one row hits a unique
		// violation.
		drop := onIdentityMove(t, lost, "RAISE EXCEPTION 'simulated race' USING ERRCODE = 'unique_violation';")
		defer drop()

		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.EqualValues(t, 1, res["moved"])
		assert.ElementsMatch(t, []any{
			map[string]any{"id": held, "reason": "identity_has_credentials"},
			map[string]any{"id": lost, "reason": "external_id_taken"},
		}, res["skipped"])
		assert.EqualValues(t, 1, res["remaining"], "the rolled-back group is still to do")
		assert.Equal(t, tn.inbox, onlyRow(t, tn.account, wonExt).ProjectID)
		assert.Equal(t, won, onlyRow(t, tn.account, wonExt).ID)
		for _, r := range agentRows(t, tn.account, lostExt) {
			assert.NotEqual(t, tn.inbox, r.ProjectID, "the lost group rolled back")
		}
		assert.Empty(t, auditActions(t, lost, "identity.moved"))

		drop()
		status, res = tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.EqualValues(t, 1, res["moved"], "the next call retries it")
		assert.EqualValues(t, 0, res["remaining"])
		var lostRow *domain.Identity
		for _, r := range agentRows(t, tn.account, lostExt) {
			if r.ID == lost {
				lostRow = r
			}
		}
		require.NotNil(t, lostRow)
		assert.Equal(t, tn.inbox, lostRow.ProjectID)
	})

	t.Run("a destination policy deleted under a group skips it as identity_changed", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("gone")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		drop := onIdentityMove(t, id, deletePolicyOnMove)
		defer drop()
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.Equal(t, []any{map[string]any{"id": id, "reason": "identity_changed"}}, res["skipped"])
		assert.EqualValues(t, 1, res["remaining"])
		assert.Equal(t, tn.a, onlyRow(t, tn.account, ext).ProjectID)
		drop()
		status, res = tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.Equal(t, tn.inbox, onlyRow(t, tn.account, ext).ProjectID, "the next call moves it")
	})
}

// deletePolicyOnMove, run by onIdentityMove, deletes the credential policy
// the move assigns just before the row is written: a policy deleted between
// a move's check and its write.
const deletePolicyOnMove = "DELETE FROM credential_policies WHERE id = NEW.credential_policy_id; RETURN NEW;"

// onIdentityMove runs body (PL/pgSQL) before any update that moves identity
// id to another project, until the returned func drops it.
func onIdentityMove(t *testing.T, id, body string) func() {
	t.Helper()
	ctx := context.Background()
	fn := "zz_test_move_" + strings.ReplaceAll(newUUID(t), "-", "")
	_, err := testDB.ExecContext(ctx, fmt.Sprintf(`CREATE FUNCTION %s() RETURNS trigger LANGUAGE plpgsql AS $$
		BEGIN
			%s
		END $$`, fn, body))
	require.NoError(t, err)
	_, err = testDB.ExecContext(ctx, fmt.Sprintf(`CREATE TRIGGER %s BEFORE UPDATE ON identities FOR EACH ROW
		WHEN (OLD.id = '%s' AND NEW.project_id IS DISTINCT FROM OLD.project_id) EXECUTE FUNCTION %s()`, fn, id, fn))
	require.NoError(t, err)
	var once sync.Once
	drop := func() {
		once.Do(func() {
			_, _ = testDB.ExecContext(ctx, fmt.Sprintf("DROP TRIGGER IF EXISTS %s ON identities; DROP FUNCTION IF EXISTS %s()", fn, fn))
		})
	}
	t.Cleanup(drop)
	return drop
}

// ── Locate ───────────────────────────────────────────────────────────────────

func TestDiscoveryInbox_Locate(t *testing.T) {
	tn := newInboxTenant(t)
	one, two := uid("loc"), uid("loc")
	oneID := tn.ingest(t, tn.inbox, one, nil)["identity"].(map[string]any)["id"].(string)
	adopted := cloneInto(t, oneID, tn.a, domain.IdentityStatusActive)
	twoID := tn.ingest(t, tn.b, two, nil)["identity"].(map[string]any)["id"].(string)
	tn.ingest(t, tn.b, uid("loc"), nil)
	tn.ingest(t, tn.b, one, map[string]any{"origin": "entra"})

	status, body := tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "external_ids": []string{one, two}})
	require.Equal(t, http.StatusOK, status, "%v", body)
	items := body["items"].([]any)
	require.Len(t, items, 3)
	byID := map[string]map[string]any{}
	for _, it := range items {
		m := it.(map[string]any)
		byID[m["id"].(string)] = m
	}
	assert.Equal(t, tn.inbox, byID[oneID]["project_id"])
	assert.Equal(t, "discovered", byID[oneID]["status"])
	for _, m := range byID {
		assert.Equal(t, tn.account, m["account_id"], "every item names its account")
		assert.Equal(t, "okta", m["origin"], "and its origin")
	}
	assert.Equal(t, tn.a, byID[adopted.ID]["project_id"])
	assert.Equal(t, "active", byID[adopted.ID]["status"])
	assert.NotNil(t, byID[adopted.ID]["adopted_at"])
	assert.Equal(t, tn.b, byID[twoID]["project_id"])
	assert.Equal(t, "conn-1", byID[twoID]["source_id"])

	other := newInboxTenant(t)
	status, body = other.call(t, other.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "external_ids": []string{one}})
	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, body["items"], "another account sees nothing")

	status, _ = tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "native", "external_ids": []string{one}})
	assert.Equal(t, http.StatusBadRequest, status)
	ids := make([]string, 1001)
	for i := range ids {
		ids[i] = fmt.Sprintf("x%d", i)
	}
	status, body = tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "external_ids": ids})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_field", body["code"])
	status, body = tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"external_ids": []string{one}})
	assert.Equal(t, http.StatusBadRequest, status, "a missing origin is 400 invalid_field")
	assert.Equal(t, "invalid_field", body["code"])
}

// ── (f) Prune, release and purge across the account ──────────────────────────

func TestDiscoveryInbox_SourceSweepsAcrossAccount(t *testing.T) {
	t.Run("prune", func(t *testing.T) {
		tn := newInboxTenant(t)
		stale, other := uid("stale"), uid("other-src")
		tn.ingest(t, tn.a, stale, nil)
		tn.ingest(t, tn.b, other, map[string]any{"source_id": "conn-2"})
		time.Sleep(20 * time.Millisecond)
		status, body := tn.call(t, tn.inbox, "/identities/discovered/prune", map[string]any{
			"origin": "okta", "source_id": "conn-1", "not_seen_since": time.Now().UTC().Format(time.RFC3339Nano),
		})
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.EqualValues(t, 1, body["deactivated"])
		assert.Equal(t, domain.IdentityStatusDeactivated, onlyRow(t, tn.account, stale).Status)
		assert.Equal(t, domain.IdentityStatusDiscovered, onlyRow(t, tn.account, other).Status, "another source's rows are untouched")
	})

	t.Run("release", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("rel")
		tn.ingest(t, tn.a, ext, nil)
		status, body := tn.call(t, tn.inbox, "/identities/discovered/release-source", map[string]any{"origin": "okta", "source_id": "conn-1"})
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.EqualValues(t, 1, body["released"])
		assert.Equal(t, "", onlyRow(t, tn.account, ext).SourceID)
	})

	t.Run("purge keeps adopted rows", func(t *testing.T) {
		tn := newInboxTenant(t)
		gone, kept := uid("gone"), uid("kept")
		tn.ingest(t, tn.a, gone, nil)
		keptID := tn.ingest(t, tn.inbox, kept, nil)["identity"].(map[string]any)["id"].(string)
		status, _ := tn.adoptInto(t, tn.inbox, keptID, map[string]any{"project_id": tn.b, "owner_user_id": "u"})
		require.Equal(t, http.StatusOK, status)
		status, body := tn.call(t, tn.inbox, "/identities/discovered/purge-source", map[string]any{"origin": "okta", "source_id": "conn-1"})
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.EqualValues(t, 1, body["removed"])
		assert.Empty(t, agentRows(t, tn.account, gone))
		assert.Len(t, agentRows(t, tn.account, kept), 1)
	})

	t.Run("another account is never reached", func(t *testing.T) {
		tn, other := newInboxTenant(t), newInboxTenant(t)
		ext := uid("iso")
		tn.ingest(t, tn.a, ext, nil)
		status, body := other.call(t, other.inbox, "/identities/discovered/purge-source", map[string]any{"origin": "okta", "source_id": "conn-1"})
		require.Equal(t, http.StatusOK, status)
		assert.EqualValues(t, 0, body["removed"])
		assert.Len(t, agentRows(t, tn.account, ext), 1)
	})
}

// ── Migration 080 ────────────────────────────────────────────────────────────

func readMigration(t *testing.T, name string) string {
	t.Helper()
	raw, err := migrations.FS.ReadFile(name)
	require.NoError(t, err)
	return string(raw)
}

// seedIssuer inserts a workload issuer row for the account.
func seedIssuer(t *testing.T, ctx context.Context, db bun.IDB, account string) string {
	t.Helper()
	var id string
	require.NoError(t, db.NewRaw(`INSERT INTO external_issuers (account_id, issuer, kind, jwks_uri, audiences, algorithms)
		VALUES (?, ?, 'workload', 'https://example.test/jwks', ARRAY['aud'], ARRAY['RS256']) RETURNING id`,
		account, "https://"+uid("iss")+".example.test").Scan(ctx, &id))
	return id
}

// seedBinding inserts a disabled binding of subject to identityID.
func seedBinding(t *testing.T, ctx context.Context, db bun.IDB, account, issuerID, subject, identityID string) {
	t.Helper()
	_, err := db.ExecContext(ctx, `INSERT INTO external_issuer_bindings (account_id, issuer_id, subject_key, identity_id) VALUES (?, ?, ?, ?)`,
		account, issuerID, subject, identityID)
	require.NoError(t, err)
}

// replay080 runs migration 080 in a transaction that first drops its index
// and seeds rows with seed, so duplicates the live index forbids can exist,
// then calls check and rolls everything back. It returns the migration's
// error.
func replay080(t *testing.T, seed func(ctx context.Context, tx bun.Tx), check func(ctx context.Context, tx bun.Tx)) error {
	t.Helper()
	ctx := context.Background()
	up := readMigration(t, "080_identity_discovered_one_per_agent.up.sql")
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "DROP INDEX identities_discovered_account_origin_external_uq")
	require.NoError(t, err)
	seed(ctx, tx)
	_, err = tx.ExecContext(ctx, up)
	if err != nil {
		return err
	}
	check(ctx, tx)
	return nil
}

// seedIdentity inserts a discovered identity for the migration replays.
func seedIdentity(t *testing.T, ctx context.Context, tx bun.Tx, account, project, ext string, status domain.IdentityStatus, updated, created time.Time) *domain.Identity {
	t.Helper()
	uri, err := domain.BuildWIMSEURI(testWIMSE, account, project, domain.IdentityTypeAgent, ext)
	require.NoError(t, err)
	row := &domain.Identity{
		ID: newUUID(t), AccountID: account, ProjectID: project, ExternalID: ext, Name: ext, WIMSEURI: uri,
		IdentityType: domain.IdentityTypeAgent, TrustLevel: domain.TrustLevelUnverified, Status: status,
		Origin: "okta", Labels: json.RawMessage(`{}`), Metadata: json.RawMessage(`{}`), Capabilities: json.RawMessage(`[]`), AllowedScopes: []string{},
		CreatedAt: created, UpdatedAt: updated,
	}
	if status != domain.IdentityStatusDiscovered {
		row.OwnerUserID = "u"
	}
	_, err = tx.NewInsert().Model(row).Exec(ctx)
	require.NoError(t, err)
	return row
}

func TestMigration080_MergesDiscoveredDuplicates(t *testing.T) {
	account := uid("m080")
	now := time.Now().UTC().Truncate(time.Millisecond)
	var (
		winner, loserOld, loserTie, keep, adopted, other *domain.Identity
		issuerID                                         string
	)
	err := replay080(t, func(ctx context.Context, tx bun.Tx) {
		// Prod shape: the same agent discovered in three projects. The
		// most recently refreshed wins.
		winner = seedIdentity(t, ctx, tx, account, "p1", "dup", domain.IdentityStatusDiscovered, now, now.Add(-time.Hour))
		loserOld = seedIdentity(t, ctx, tx, account, "p2", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now.Add(-2*time.Hour))
		loserTie = seedIdentity(t, ctx, tx, account, "p3", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now.Add(-time.Hour))
		// An adopted copy is never touched.
		adopted = seedIdentity(t, ctx, tx, account, "p4", "dup", domain.IdentityStatusPending, now, now)
		// A single discovered row is left alone.
		keep = seedIdentity(t, ctx, tx, account, "p1", "single", domain.IdentityStatusDiscovered, now, now)
		// Another account's row of the same id is another agent.
		other = seedIdentity(t, ctx, tx, uid("m080-other"), "p2", "dup", domain.IdentityStatusDiscovered, now, now)

		issuerID = seedIssuer(t, ctx, tx, account)
		bind := func(identityID, subject string) { seedBinding(t, ctx, tx, account, issuerID, subject, identityID) }
		bind(winner.ID, "shared")
		bind(loserOld.ID, "shared")   // the winner has it: deleted
		bind(loserOld.ID, "only-old") // re-pointed
		bind(loserTie.ID, "two-losers")
		bind(loserOld.ID, "two-losers") // two losers, one key: one survives
	}, func(ctx context.Context, tx bun.Tx) {
		var ids []string
		require.NoError(t, tx.NewSelect().Table("identities").Column("id").
			Where("account_id = ? AND external_id = 'dup'", account).OrderExpr("id").Scan(ctx, &ids))
		assert.ElementsMatch(t, []string{winner.ID, adopted.ID}, ids, "the losers are gone, the adopted copy stays")
		n, err := tx.NewSelect().Table("identities").Where("id IN (?)", bun.List([]string{keep.ID, other.ID})).Count(ctx)
		require.NoError(t, err)
		assert.EqualValues(t, 2, n)

		var subjects []string
		require.NoError(t, tx.NewSelect().Table("external_issuer_bindings").Column("subject_key").
			Where("identity_id = ? AND deleted_at IS NULL", winner.ID).OrderExpr("subject_key").Scan(ctx, &subjects))
		assert.Equal(t, []string{"only-old", "shared", "two-losers"}, subjects)

		var merged []struct {
			IdentityID string          `bun:"identity_id"`
			Caller     string          `bun:"caller_user_id"`
			NewData    json.RawMessage `bun:"new_data"`
		}
		require.NoError(t, tx.NewSelect().Table("identity_audit_logs").Column("identity_id", "caller_user_id", "new_data").
			Where("action = 'identity.merged' AND account_id = ?", account).Scan(ctx, &merged))
		require.Len(t, merged, 2)
		for _, m := range merged {
			assert.Contains(t, []string{loserOld.ID, loserTie.ID}, m.IdentityID)
			assert.Equal(t, "system:migration_080", m.Caller)
			assert.Contains(t, string(m.NewData), winner.ID)
		}
		var deletes int64
		deletes, err = tx.NewSelect().Table("identity_audit_logs").
			Where("action = 'DELETE' AND identity_id IN (?)", bun.List([]string{loserOld.ID, loserTie.ID})).Count(ctx)
		require.NoError(t, err)
		assert.EqualValues(t, 2, deletes, "the trigger audits each delete")

		var indexed bool
		require.NoError(t, tx.NewRaw(`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'identities_discovered_account_origin_external_uq')`).Scan(ctx, &indexed))
		assert.True(t, indexed)
	})
	require.NoError(t, err)
}

func TestMigration080_TieBreaksOnCreatedAtThenID(t *testing.T) {
	account := uid("m080-tie")
	now := time.Now().UTC().Truncate(time.Millisecond)
	var oldest, younger, sameA, sameB *domain.Identity
	err := replay080(t, func(ctx context.Context, tx bun.Tx) {
		oldest = seedIdentity(t, ctx, tx, account, "p1", "tie", domain.IdentityStatusDiscovered, now, now.Add(-time.Hour))
		younger = seedIdentity(t, ctx, tx, account, "p2", "tie", domain.IdentityStatusDiscovered, now, now)
		sameA = seedIdentity(t, ctx, tx, account, "p1", "same", domain.IdentityStatusDiscovered, now, now)
		sameB = seedIdentity(t, ctx, tx, account, "p2", "same", domain.IdentityStatusDiscovered, now, now)
	}, func(ctx context.Context, tx bun.Tx) {
		var left []string
		require.NoError(t, tx.NewSelect().Table("identities").Column("id").
			Where("account_id = ?", account).OrderExpr("external_id").Scan(ctx, &left))
		lowest := sameA.ID
		if sameB.ID < lowest {
			lowest = sameB.ID
		}
		assert.ElementsMatch(t, []string{lowest, oldest.ID}, left)
		_ = younger
	})
	require.NoError(t, err)
}

// TestMigration080_AbortsOnAnApprovalChannelWinner: nothing is merged into
// an approval channel either, and the preflight lists the loser.
func TestMigration080_AbortsOnAnApprovalChannelWinner(t *testing.T) {
	account := uid("m080-chan")
	now := time.Now().UTC()
	var loser *domain.Identity
	err := replay080(t, func(ctx context.Context, tx bun.Tx) {
		winner := seedIdentity(t, ctx, tx, account, "p1", "dup", domain.IdentityStatusDiscovered, now, now)
		loser = seedIdentity(t, ctx, tx, account, "p2", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
		_, err := tx.ExecContext(ctx, "UPDATE identities SET sub_type = 'approval_channel', identity_type = 'service' WHERE id = ?", winner.ID)
		require.NoError(t, err)
	}, func(context.Context, bun.Tx) {
		t.Fatal("the migration must abort")
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), loser.ID, "the abort names the row")
	assert.Contains(t, err.Error(), "approval channel")
}

// TestMigration080_WinnerTakesALosersSourceID: as MergeDiscoveredInto does,
// a winner without a source_id (NULL or ”) takes its most recently
// refreshed loser's that has one, skipping a newer loser with ”, and a
// winner with one keeps it. The ids are fixed so the id order disagrees with
// the refresh order: the newer loser has the higher id.
func TestMigration080_WinnerTakesALosersSourceID(t *testing.T) {
	account := uid("m080-src")
	now := time.Now().UTC().Truncate(time.Millisecond)
	var bare, blank, kept *domain.Identity
	setSource := func(t *testing.T, ctx context.Context, tx bun.Tx, id, source string) {
		_, err := tx.ExecContext(ctx, "UPDATE identities SET source_id = ? WHERE id = ?", source, id)
		require.NoError(t, err)
	}
	seedAs := func(t *testing.T, ctx context.Context, tx bun.Tx, id, project, ext string, updated time.Time) *domain.Identity {
		row := seedIdentity(t, ctx, tx, account, project, ext, domain.IdentityStatusDiscovered, updated, now)
		_, err := tx.ExecContext(ctx, "UPDATE identities SET id = ? WHERE id = ?", id, row.ID)
		require.NoError(t, err)
		row.ID = id
		return row
	}
	err := replay080(t, func(ctx context.Context, tx bun.Tx) {
		// A winner with a NULL source_id.
		bare = seedAs(t, ctx, tx, "f0000000-0000-4000-8000-000000000001", "p1", "bare", now)
		older := seedAs(t, ctx, tx, "00000000-0000-4000-8000-000000000001", "p2", "bare", now.Add(-2*time.Minute))
		newer := seedAs(t, ctx, tx, "00000000-0000-4000-8000-000000000002", "p3", "bare", now.Add(-time.Minute))
		setSource(t, ctx, tx, older.ID, "src-older")
		setSource(t, ctx, tx, newer.ID, "src-newer")

		// A winner with '' and a newest loser with '', which is skipped.
		blank = seedAs(t, ctx, tx, "f0000000-0000-4000-8000-000000000002", "p1", "blank", now)
		empty := seedAs(t, ctx, tx, "00000000-0000-4000-8000-000000000013", "p2", "blank", now.Add(-time.Minute))
		listed := seedAs(t, ctx, tx, "00000000-0000-4000-8000-000000000012", "p3", "blank", now.Add(-2*time.Minute))
		setSource(t, ctx, tx, blank.ID, "")
		setSource(t, ctx, tx, empty.ID, "")
		setSource(t, ctx, tx, listed.ID, "src-listed")

		kept = seedIdentity(t, ctx, tx, account, "p1", "kept", domain.IdentityStatusDiscovered, now, now)
		loser := seedIdentity(t, ctx, tx, account, "p2", "kept", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
		setSource(t, ctx, tx, kept.ID, "src-winner")
		setSource(t, ctx, tx, loser.ID, "src-loser")
	}, func(ctx context.Context, tx bun.Tx) {
		source := func(id string) string {
			var s string
			require.NoError(t, tx.NewSelect().Table("identities").ColumnExpr("COALESCE(source_id, '')").Where("id = ?", id).Scan(ctx, &s))
			return s
		}
		assert.Equal(t, "src-newer", source(bare.ID), "a winner without a source_id takes the most recently refreshed loser's")
		assert.Equal(t, "src-listed", source(blank.ID), "a loser with '' has none to give")
		assert.Equal(t, "src-winner", source(kept.ID), "a winner keeps its own source_id")

		n, err := tx.NewSelect().Table("identity_audit_logs").
			Where("action = 'UPDATE' AND identity_id = ? AND caller_user_id = 'system:migration_080'", bare.ID).Count(ctx)
		require.NoError(t, err)
		assert.EqualValues(t, 1, n, "the carry-over is audited as the migration's")
	})
	require.NoError(t, err)
}

// unmergeableLosers are the ways a would-be loser of migration 080's merge
// makes it abort, each applied to the loser in the seeding transaction.
func unmergeableLosers(t *testing.T) map[string]func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
	return map[string]func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity){
		"an OAuth client": func(ctx context.Context, tx bun.Tx, _ string, loser *domain.Identity) {
			_, err := tx.ExecContext(ctx, "INSERT INTO oauth_clients (client_id, name, identity_id) VALUES (?, 'held', ?)", uid("client"), loser.ID)
			require.NoError(t, err)
		},
		"an active service key": func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
			_, err := tx.ExecContext(ctx, `INSERT INTO service_keys (name, key_prefix, key_hash, account_id, project_id, identity_id, created_by)
				VALUES ('k', 'zid_sk_x', ?, ?, ?, ?, 'u')`, uid("hash"), account, loser.ProjectID, loser.ID)
			require.NoError(t, err)
		},
		"an unrevoked issued credential": func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
			_, err := tx.ExecContext(ctx, `INSERT INTO issued_credentials (identity_id, account_id, project_id, jti, subject, expires_at)
				VALUES (?, ?, ?, ?, 'sub', now() + interval '1 hour')`, loser.ID, account, loser.ProjectID, uid("jti"))
			require.NoError(t, err)
		},
		"an active refresh token": func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
			_, err := tx.ExecContext(ctx, `INSERT INTO refresh_tokens (token_hash, client_id, account_id, project_id, user_id, identity_id, family_id, expires_at)
				VALUES (?, 'c', ?, ?, 'u', ?, gen_random_uuid(), now() + interval '1 hour')`, uid("rt"), account, loser.ProjectID, loser.ID)
			require.NoError(t, err)
		},
		"an enabled binding": func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
			issuer := seedIssuer(t, ctx, tx, account)
			_, err := tx.ExecContext(ctx, `INSERT INTO external_issuer_bindings (account_id, issuer_id, subject_key, identity_id, enabled) VALUES (?, ?, 'sub', ?, true)`,
				account, issuer, loser.ID)
			require.NoError(t, err)
		},
		"a parent": func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
			parent := seedIdentity(t, ctx, tx, account, loser.ProjectID, uid("parent"), domain.IdentityStatusActive, time.Now(), time.Now())
			_, err := tx.ExecContext(ctx, "UPDATE identities SET parent_identity_id = ? WHERE id = ?", parent.ID, loser.ID)
			require.NoError(t, err)
		},
		"an approval channel": func(ctx context.Context, tx bun.Tx, _ string, loser *domain.Identity) {
			_, err := tx.ExecContext(ctx, "UPDATE identities SET sub_type = 'approval_channel', identity_type = 'service' WHERE id = ?", loser.ID)
			require.NoError(t, err)
		},
		"a child": func(ctx context.Context, tx bun.Tx, account string, loser *domain.Identity) {
			child := seedIdentity(t, ctx, tx, account, loser.ProjectID, uid("child"), domain.IdentityStatusActive, time.Now(), time.Now())
			_, err := tx.ExecContext(ctx, "UPDATE identities SET parent_identity_id = ? WHERE id = ?", loser.ID, child.ID)
			require.NoError(t, err)
		},
	}
}

func TestMigration080_AbortsOnALoserThatCannotBeMerged(t *testing.T) {
	for name, hold := range unmergeableLosers(t) {
		t.Run(name, func(t *testing.T) {
			account := uid("m080-abort")
			now := time.Now().UTC()
			var loser *domain.Identity
			err := replay080(t, func(ctx context.Context, tx bun.Tx) {
				seedIdentity(t, ctx, tx, account, "p1", "dup", domain.IdentityStatusDiscovered, now, now)
				loser = seedIdentity(t, ctx, tx, account, "p2", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
				hold(ctx, tx, account, loser)
			}, func(context.Context, bun.Tx) {
				t.Fatal("the migration must abort")
			})
			require.Error(t, err)
			assert.Contains(t, err.Error(), loser.ID, "the abort names the row")
		})
	}
}

// TestMigration080_DownDropsTheIndex replays the down migration and the up
// again in one rolled-back transaction.
func TestMigration080_DownDropsTheIndex(t *testing.T) {
	ctx := context.Background()
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, readMigration(t, "080_identity_discovered_one_per_agent.down.sql"))
	require.NoError(t, err)
	var indexed bool
	require.NoError(t, tx.NewRaw(`SELECT EXISTS (SELECT 1 FROM pg_indexes WHERE indexname = 'identities_discovered_account_origin_external_uq')`).Scan(ctx, &indexed))
	assert.False(t, indexed)
	_, err = tx.ExecContext(ctx, readMigration(t, "080_identity_discovered_one_per_agent.up.sql"))
	require.NoError(t, err, "the up migration runs again after the down")
}

// ── Locate by source, and source_id kept through every move ──────────────────

func TestDiscoveryInbox_LocateBySource(t *testing.T) {
	tn := newInboxTenant(t)
	// Adopted in project A from the inbox; the connector's source no longer
	// lists its external id, which is what Discovery looks for.
	gone := uid("gone")
	goneID := tn.ingest(t, tn.inbox, gone, nil)["identity"].(map[string]any)["id"].(string)
	status, _ := tn.adoptInto(t, tn.inbox, goneID, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
	require.Equal(t, http.StatusOK, status)
	// Active in project B (adopted in place, then activated).
	active := uid("active")
	activeID := tn.ingest(t, tn.b, active, nil)["identity"].(map[string]any)["id"].(string)
	resp := doRequest(t, http.MethodPatch, adminPath("/identities/"+activeID), map[string]any{"status": "active", "owner_user_id": "u"}, tn.headers(tn.b))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	// Never returned: still discovered, dismissed without adoption, another
	// connector, another origin.
	tn.ingest(t, tn.inbox, uid("still-discovered"), nil)
	dismissedID := tn.ingest(t, tn.inbox, uid("dismissed"), nil)["identity"].(map[string]any)["id"].(string)
	status, _ = tn.call(t, tn.inbox, "/identities/"+dismissedID+"/dismiss", nil)
	require.Equal(t, http.StatusOK, status)
	otherConn := tn.ingest(t, tn.inbox, uid("other-conn"), map[string]any{"source_id": "conn-2"})["identity"].(map[string]any)["id"].(string)
	status, _ = tn.adoptInto(t, tn.inbox, otherConn, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
	require.Equal(t, http.StatusOK, status)
	entraID := tn.ingest(t, tn.inbox, uid("entra"), map[string]any{"origin": "entra"})["identity"].(map[string]any)["id"].(string)
	status, _ = tn.adoptInto(t, tn.inbox, entraID, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
	require.Equal(t, http.StatusOK, status)

	status, body := tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "source_ids": []string{"conn-1"}})
	require.Equal(t, http.StatusOK, status, "%v", body)
	items := body["items"].([]any)
	got := map[string]map[string]any{}
	for _, it := range items {
		m := it.(map[string]any)
		got[m["id"].(string)] = m
	}
	require.Len(t, got, 2, "%v", items)
	for _, m := range got {
		assert.Equal(t, tn.account, m["account_id"])
		assert.Equal(t, "okta", m["origin"])
	}
	assert.Equal(t, gone, got[goneID]["external_id"])
	assert.Equal(t, tn.a, got[goneID]["project_id"])
	assert.Equal(t, "pending", got[goneID]["status"])
	assert.Equal(t, "conn-1", got[goneID]["source_id"])
	assert.Equal(t, tn.b, got[activeID]["project_id"])
	assert.Equal(t, "active", got[activeID]["status"])

	status, body = tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "source_ids": []string{"conn-1", "conn-2"}})
	require.Equal(t, http.StatusOK, status)
	assert.Len(t, body["items"], 3)

	status, body = tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "source_ids": []string{"conn-1"}, "external_ids": []string{gone}})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_field", body["code"])
	status, body = tn.call(t, tn.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta"})
	assert.Equal(t, http.StatusBadRequest, status)
	assert.Equal(t, "invalid_field", body["code"])

	other := newInboxTenant(t)
	status, body = other.call(t, other.inbox, "/identities/discovered/locate", map[string]any{"origin": "okta", "source_ids": []string{"conn-1"}})
	require.Equal(t, http.StatusOK, status)
	assert.Empty(t, body["items"], "another account sees nothing")
}

// TestDiscoveryInbox_SourceIDKept pins that no move and no reconcile clears
// source_id: governance keys on it.
func TestDiscoveryInbox_SourceIDKept(t *testing.T) {
	tn := newInboxTenant(t)
	ext := uid("src")
	id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	requireSource := func(step string) {
		t.Helper()
		assert.Equal(t, "conn-1", onlyRow(t, tn.account, ext).SourceID, step)
	}

	status, got := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
	require.Equal(t, http.StatusOK, status)
	assert.Equal(t, "conn-1", got["source_id"])
	requireSource("adopt-into-project")

	// A sync without a source_id, and one from another connector, change
	// nothing about it.
	tn.ingest(t, tn.inbox, ext, map[string]any{"source_id": ""})
	requireSource("reconcile without a source")
	tn.ingest(t, tn.inbox, ext, map[string]any{"source_id": "conn-2"})
	requireSource("reconcile from another connector")

	status, _ = tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
	require.Equal(t, http.StatusOK, status)
	requireSource("dismiss back to the inbox")

	status, _ = tn.call(t, tn.inbox, "/identities/"+id+"/dismiss", nil)
	require.Equal(t, http.StatusOK, status)
	requireSource("dismissed")

	moved := uid("src-moved")
	tn.ingest(t, tn.a, moved, nil)
	status, _ = tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
	require.Equal(t, http.StatusOK, status)
	row := onlyRow(t, tn.account, moved)
	assert.Equal(t, tn.inbox, row.ProjectID)
	assert.Equal(t, "conn-1", row.SourceID, "relocate")
}

// TestMigration080_SourceIndexServesAccountWideQueries checks the planner can
// answer the account-wide source queries from the new index, with source_id
// in its index condition.
func TestMigration080_SourceIndexServesAccountWideQueries(t *testing.T) {
	ctx := context.Background()
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	// On a near-empty table the planner may pick 036's per-project source
	// index with a filter; take it away to see the new one is usable.
	_, err = tx.ExecContext(ctx, "SET LOCAL enable_seqscan = off; DROP INDEX idx_identities_source")
	require.NoError(t, err)
	var plan []string
	require.NoError(t, tx.NewRaw(`EXPLAIN SELECT id FROM identities
		WHERE account_id = 'a' AND origin = 'okta' AND source_id IN ('c1', 'c2') AND status <> 'discovered'`).Scan(ctx, &plan))
	joined := strings.Join(plan, "\n")
	assert.Contains(t, joined, "idx_identities_account_origin_source")
	assert.Contains(t, joined, "source_id")
}

// TestDiscoveryInbox_AdoptIntoProjectIdentityChanged: a write that commits
// between the adoption's read and its row lock wins, and the adoption is
// refused with 409 identity_changed instead of overwriting it.
func TestDiscoveryInbox_AdoptIntoProjectIdentityChanged(t *testing.T) {
	tn := newInboxTenant(t)
	ext := uid("changed")
	id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	// The target's default policy exists before the race, so the adoption
	// goes straight to its read and lock.
	tn.ingest(t, tn.a, uid("warm"), nil)

	ctx := context.Background()
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.ExecContext(ctx, "SELECT id FROM identities WHERE id = ? FOR UPDATE", id)
	require.NoError(t, err)

	type result struct {
		status int
		body   map[string]any
	}
	done := make(chan result, 1)
	go func() {
		raw, _ := json.Marshal(map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		req, _ := http.NewRequest(http.MethodPost, testServer.URL+adminPath("/identities/"+id+"/adopt-into-project"), bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/json")
		for k, v := range tn.headers(tn.inbox) {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			done <- result{status: -1}
			return
		}
		defer func() { _ = resp.Body.Close() }()
		var body map[string]any
		_ = json.NewDecoder(resp.Body).Decode(&body)
		done <- result{status: resp.StatusCode, body: body}
	}()

	// Let the adoption read the row and wait on its lock, then win the row.
	require.Eventually(t, func() bool {
		var waiting int
		err := testDB.NewRaw(`SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND query LIKE '%FOR UPDATE%' AND query LIKE ?`, "%"+ext+"%").Scan(ctx, &waiting)
		return err == nil && waiting > 0
	}, 10*time.Second, 20*time.Millisecond, "the adoption waits on the row lock")
	_, err = tx.ExecContext(ctx, "UPDATE identities SET status = 'pending', owner_user_id = 'someone-else', adopted_at = now() WHERE id = ?", id)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())

	select {
	case r := <-done:
		assert.Equal(t, http.StatusConflict, r.status, "%v", r.body)
		assert.Equal(t, "identity_changed", r.body["code"])
	case <-time.After(10 * time.Second):
		t.Fatal("the adoption did not return")
	}
	row := onlyRow(t, tn.account, ext)
	assert.Equal(t, tn.inbox, row.ProjectID, "the concurrent write stands")
	assert.Equal(t, "someone-else", row.OwnerUserID)
}

// TestDiscoveryInbox_MergeRefusesEnabledBinding: a discovered row of the
// agent with an enabled binding (which authenticates traffic) is never merged
// away: relocate skips it and a dismiss that would merge it answers 409.
func TestDiscoveryInbox_MergeRefusesEnabledBinding(t *testing.T) {
	ctx := context.Background()
	enable := func(t *testing.T, account, identityID string) {
		t.Helper()
		_, err := testDB.ExecContext(ctx, `INSERT INTO external_issuer_bindings (account_id, issuer_id, subject_key, identity_id, enabled) VALUES (?, ?, ?, ?, true)`,
			account, seedIssuer(t, ctx, testDB, account), uid("sub"), identityID)
		require.NoError(t, err)
	}

	t.Run("relocate skips it", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("enabled")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		enable(t, tn.account, id)
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.Equal(t, []any{map[string]any{"id": id, "reason": "identity_has_enabled_binding"}}, res["skipped"])
		assert.Equal(t, tn.a, onlyRow(t, tn.account, ext).ProjectID)
	})

	t.Run("dismiss that would merge it answers 409", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("enabled")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, _ := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		require.Equal(t, http.StatusOK, status)
		stale := cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
		enable(t, tn.account, stale.ID)
		status, body := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		assert.Equal(t, http.StatusConflict, status)
		assert.Equal(t, "identity_has_enabled_binding", body["code"])
		assert.Len(t, agentRows(t, tn.account, ext), 2)
	})
}

// TestDiscoveryInbox_CallerIdentityRevertNeedingMergeRefused: a request
// authenticated as an identity may revert its own pending child in place,
// but not when that would merge (delete) a discovered row of the agent
// elsewhere in the account.
func TestDiscoveryInbox_CallerIdentityRevertNeedingMergeRefused(t *testing.T) {
	tn := newTreeTenant()
	parent := mustTreeIdentity(t, tn.headers(), map[string]any{"owner_user_id": "owner-alice"})
	child := mustTreeIdentity(t, tn.as(parent.ID), map[string]any{})
	ctx := context.Background()
	_, err := testDB.NewUpdate().Table("identities").Set("status = 'pending'").Where("id = ?", child.ID).Exec(ctx)
	require.NoError(t, err)
	other := uid("proj-other")
	stale := cloneInto(t, child.ID, other, domain.IdentityStatusDiscovered)

	status, raw := treeRequest(t, http.MethodPost, adminPath("/identities/"+child.ID+"/dismiss"), nil, tn.as(parent.ID))
	assert.Equal(t, http.StatusForbidden, status, "%s", raw)
	assert.Contains(t, string(raw), "caller_identity_not_allowed")
	n, err := testDB.NewSelect().Table("identities").Where("id = ?", stale.ID).Count(ctx)
	require.NoError(t, err)
	assert.EqualValues(t, 1, n, "the other project's row is untouched")
	assert.Equal(t, "pending", getTreeIdentity(t, tn, child.ID).Status)
}

// ── Approval channels, deleted policies and the other round-2 guards ─────────

// makeApprovalChannel makes identity id an approval channel (sub_type
// approval_channel), as a trusted write would.
func (tn inboxTenant) makeApprovalChannel(t *testing.T, _ string, id string) {
	t.Helper()
	_, err := testDB.NewUpdate().Table("identities").Set("sub_type = 'approval_channel'").Where("id = ?", id).Exec(context.Background())
	require.NoError(t, err)
}

func TestDiscoveryInbox_ApprovalChannels(t *testing.T) {
	adopted := func(t *testing.T, tn inboxTenant) (string, string) {
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, body := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		require.Equal(t, http.StatusOK, status, "%v", body)
		return id, ext
	}

	t.Run("adopt-into-project moves an approval channel only on a trusted write", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		tn.makeApprovalChannel(t, tn.inbox, id)
		status, body := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		assert.Equal(t, http.StatusConflict, status, "%v", body)
		assert.Equal(t, "identity_is_approval_channel", body["code"])
		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, tn.inbox, row.ProjectID)
		assert.Equal(t, domain.IdentityStatusDiscovered, row.Status)

		trusted := tn.headers(tn.inbox)
		trusted[testApprovalChannelWriteHeader] = "1"
		resp := post(t, adminPath("/identities/"+id+"/adopt-into-project"), map[string]any{"project_id": tn.a, "owner_user_id": "u"}, trusted)
		got := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", got)
		assert.Equal(t, tn.a, onlyRow(t, tn.account, ext).ProjectID)
	})

	t.Run("dismiss refuses to move a pending approval channel", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		tn.makeApprovalChannel(t, tn.a, id)
		status, body := tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		assert.Equal(t, http.StatusConflict, status, "%v", body)
		assert.Equal(t, "identity_is_approval_channel", body["code"])
		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, tn.a, row.ProjectID)
		assert.Equal(t, domain.IdentityStatusPending, row.Status)
	})

	t.Run("dismiss never merges an approval channel away", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		stale := cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
		tn.makeApprovalChannel(t, tn.inbox, stale.ID)
		for _, body := range []any{map[string]any{"return_to_project_id": tn.inbox}, nil} {
			status, got := tn.call(t, tn.a, "/identities/"+id+"/dismiss", body)
			assert.Equal(t, http.StatusConflict, status, "%v", got)
			assert.Equal(t, "identity_is_approval_channel", got["code"])
			assert.Len(t, agentRows(t, tn.account, ext), 2, "nothing is merged")
		}
	})

	t.Run("dismiss reverts a pending approval channel only on a trusted write", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		tn.makeApprovalChannel(t, tn.a, id)
		status, got := tn.call(t, tn.a, "/identities/"+id+"/dismiss", nil)
		assert.Equal(t, http.StatusConflict, status, "%v", got)
		assert.Equal(t, "identity_is_approval_channel", got["code"])
		assert.Equal(t, domain.IdentityStatusPending, onlyRow(t, tn.account, ext).Status)

		trusted := tn.headers(tn.a)
		trusted[testApprovalChannelWriteHeader] = "1"
		resp := post(t, adminPath("/identities/"+id+"/dismiss"), nil, trusted)
		body := decode(t, resp)
		require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
		assert.Equal(t, domain.IdentityStatusDiscovered, onlyRow(t, tn.account, ext).Status)
	})

	t.Run("dismiss never merges into an approval channel, trusted or not", func(t *testing.T) {
		tn := newInboxTenant(t)
		id, ext := adopted(t, tn)
		cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
		tn.makeApprovalChannel(t, tn.a, id)
		trusted := tn.headers(tn.a)
		trusted[testApprovalChannelWriteHeader] = "1"
		for _, headers := range []map[string]string{tn.headers(tn.a), trusted} {
			resp := post(t, adminPath("/identities/"+id+"/dismiss"), nil, headers)
			got := decode(t, resp)
			assert.Equal(t, http.StatusConflict, resp.StatusCode, "%v", got)
			assert.Equal(t, "identity_is_approval_channel", got["code"])
			assert.Len(t, agentRows(t, tn.account, ext), 2, "nothing is merged into the channel")
		}
	})

	t.Run("relocate skips an approval channel", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
		tn.makeApprovalChannel(t, tn.a, id)
		status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
		require.Equal(t, http.StatusOK, status, "%v", res)
		assert.Equal(t, []any{map[string]any{"id": id, "reason": "identity_is_approval_channel"}}, res["skipped"])
		assert.Equal(t, tn.a, onlyRow(t, tn.account, ext).ProjectID)
	})
}

// TestDiscoveryInbox_RelocateNeverMergesIntoAnApprovalChannel: a group
// whose winner, already in the destination, is an approval channel stays as
// it is. Two discovered rows of one agent exist only without migration 080's
// index (rows written before it), so the test drops it for its duration.
func TestDiscoveryInbox_RelocateNeverMergesIntoAnApprovalChannel(t *testing.T) {
	ctx := context.Background()
	tn := newInboxTenant(t)
	withoutDiscoveredIndex(t, tn.account)
	ext := uid("agent")
	channel := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	stale := cloneInto(t, channel, tn.a, domain.IdentityStatusDiscovered)
	_, err := testDB.ExecContext(ctx, "UPDATE identities SET updated_at = updated_at - interval '1 hour' WHERE id = ?", stale.ID)
	require.NoError(t, err)
	tn.makeApprovalChannel(t, tn.inbox, channel)

	status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
	require.Equal(t, http.StatusOK, status, "%v", res)
	assert.Equal(t, []any{map[string]any{"id": stale.ID, "reason": "identity_is_approval_channel"}}, res["skipped"])
	assert.EqualValues(t, 0, res["merged"])
	assert.Len(t, agentRows(t, tn.account, ext), 2, "nothing is merged into the channel")
}

// withoutDiscoveredIndex drops migration 080's unique index for the test, so
// two discovered rows of one agent (rows written before it) can exist, and
// in cleanup deletes account's rows and builds the index again. The test
// must not run in parallel.
func withoutDiscoveredIndex(t *testing.T, account string) {
	t.Helper()
	ctx := context.Background()
	_, err := testDB.ExecContext(ctx, "DROP INDEX identities_discovered_account_origin_external_uq")
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := testDB.ExecContext(ctx, "DELETE FROM identities WHERE account_id = ?", account)
		require.NoError(t, err)
		_, err = testDB.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS identities_discovered_account_origin_external_uq
			ON identities (account_id, origin, external_id) WHERE status = 'discovered'`)
		require.NoError(t, err)
	})
}

// TestDiscoveryInbox_RelocateMergesInTheMergeRuleOrder: a winner without a
// source_id takes its most recently refreshed loser's, as migration 080
// does, whatever order the rows are read in (by id: the older loser has the
// lower id here).
func TestDiscoveryInbox_RelocateMergesInTheMergeRuleOrder(t *testing.T) {
	ctx := context.Background()
	tn := newInboxTenant(t)
	withoutDiscoveredIndex(t, tn.account)
	ext := uid("agent")
	winner := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	older := cloneInto(t, winner, tn.a, domain.IdentityStatusDiscovered)
	newer := cloneInto(t, winner, tn.b, domain.IdentityStatusDiscovered)
	set := func(id, newID, source string, age time.Duration) {
		_, err := testDB.ExecContext(ctx, "UPDATE identities SET id = ?, source_id = ?, updated_at = now() - ?::interval WHERE id = ?",
			newID, source, fmt.Sprintf("%d seconds", int(age.Seconds())), id)
		require.NoError(t, err)
	}
	set(older.ID, "00000000-0000-4000-8000-000000000001", "src-older", 2*time.Hour)
	set(newer.ID, "00000000-0000-4000-8000-000000000002", "src-newer", time.Hour)
	_, err := testDB.ExecContext(ctx, "UPDATE identities SET source_id = NULL, updated_at = now() WHERE id = ?", winner)
	require.NoError(t, err)

	status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
	require.Equal(t, http.StatusOK, status, "%v", res)
	assert.EqualValues(t, 2, res["merged"])
	row := onlyRow(t, tn.account, ext)
	assert.Equal(t, winner, row.ID)
	assert.Equal(t, "src-newer", row.SourceID, "the most recently refreshed loser's source_id")
}

// TestDiscoveryInbox_RelocateNamesAnApprovalChannelInTheDestination: a
// discovered approval channel already in the destination that would lose the
// merge keeps the group out, listed as identity_is_approval_channel.
func TestDiscoveryInbox_RelocateNamesAnApprovalChannelInTheDestination(t *testing.T) {
	ctx := context.Background()
	tn := newInboxTenant(t)
	withoutDiscoveredIndex(t, tn.account)
	ext := uid("agent")
	channel := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	outside := cloneInto(t, channel, tn.a, domain.IdentityStatusDiscovered)
	// The outside row is the more recently refreshed: it would win.
	_, err := testDB.ExecContext(ctx, "UPDATE identities SET updated_at = now() - interval '1 hour' WHERE id = ?", channel)
	require.NoError(t, err)
	tn.makeApprovalChannel(t, tn.inbox, channel)

	status, res := tn.call(t, tn.inbox, "/identities/discovered/relocate", nil)
	require.Equal(t, http.StatusOK, status, "%v", res)
	assert.Equal(t, []any{map[string]any{"id": outside.ID, "reason": "identity_is_approval_channel"}}, res["skipped"])
	assert.Len(t, agentRows(t, tn.account, ext), 2, "nothing is merged")
}

// TestIdentityService_UpdateCannotRevertAnAdoption: status discovered is
// set only by dismiss, which checks an approval channel's trusted write and
// merges the agent's other discovered row; a bare status update is refused
// whatever path it comes by.
func TestIdentityService_UpdateCannotRevertAnAdoption(t *testing.T) {
	ctx := context.Background()
	svc := service.NewIdentityService(postgres.NewIdentityRepository(testDB),
		service.NewCredentialPolicyService(postgres.NewCredentialPolicyRepository(testDB)), nil, nil, nil, testWIMSE)
	tn := newInboxTenant(t)
	ext := uid("agent")
	id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
	resp := post(t, adminPath("/identities/"+id+"/adopt"), map[string]any{"owner_user_id": "u"}, tn.headers(tn.a))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	discovered := domain.IdentityStatusDiscovered
	for name, ctx := range map[string]context.Context{
		"untrusted": ctx,
		"trusted":   service.WithTrustedApprovalChannelWrite(ctx),
	} {
		t.Run(name, func(t *testing.T) {
			_, err := svc.UpdateIdentity(ctx, id, tn.account, tn.a, service.UpdateIdentityRequest{Status: &discovered})
			require.ErrorIs(t, err, service.ErrInvalidIdentityField)
			assert.Contains(t, err.Error(), "dismiss")
			row := onlyRow(t, tn.account, ext)
			assert.Equal(t, domain.IdentityStatusPending, row.Status)
			assert.Equal(t, "u", row.OwnerUserID)
		})
	}
}

// TestIdentityRepository_MergeRefusesApprovalChannels pins the store's second
// line: MergeDiscoveredInto never deletes or merges into an approval channel,
// and SupersedeDiscovered never deletes one. The channel is the in-memory
// copy of a stored row: the store refuses before it writes anything.
func TestIdentityRepository_MergeRefusesApprovalChannels(t *testing.T) {
	ctx := context.Background()
	repo := postgres.NewIdentityRepository(testDB)
	tn := newInboxTenant(t)
	ext := uid("agent")
	id := tn.ingest(t, tn.a, ext, nil)["identity"].(map[string]any)["id"].(string)
	load := func() *domain.Identity {
		row := &domain.Identity{}
		require.NoError(t, testDB.NewSelect().Model(row).Where("id = ?", id).Scan(ctx))
		return row
	}
	plain := load()
	channel := load()
	channel.SubType = domain.SubTypeApprovalChannel
	other := load()
	other.ID = newUUID(t)

	for name, merge := range map[string]func(ctx context.Context) error{
		"merging a channel away": func(ctx context.Context) error {
			return repo.MergeDiscoveredInto(ctx, other, channel, "test", nil)
		},
		"merging into a channel": func(ctx context.Context) error {
			return repo.MergeDiscoveredInto(ctx, channel, other, "test", nil)
		},
		"superseding a channel": func(ctx context.Context) error {
			return repo.SupersedeDiscovered(ctx, channel, []string{other.ID}, "test", nil)
		},
	} {
		t.Run(name, func(t *testing.T) {
			err := repo.RunInTx(ctx, merge)
			require.ErrorIs(t, err, postgres.ErrApprovalChannelMerge)
			assert.Equal(t, plain.ID, onlyRow(t, tn.account, ext).ID, "the row is still there")
		})
	}
}

func TestDiscoveryInbox_PolicyDeletedDuringMove(t *testing.T) {
	t.Run("adopt-into-project answers 400 credential_policy_not_found and changes nothing", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		policyID := createRichCredentialPolicy(t, map[string]any{"name": uid("p"), "max_ttl_seconds": 600, "allowed_grant_types": []string{"client_credentials"}}, tn.headers(tn.a))
		onIdentityMove(t, id, deletePolicyOnMove)
		status, body := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u", "credential_policy_id": policyID})
		assert.Equal(t, http.StatusBadRequest, status, "%v", body)
		assert.Equal(t, "credential_policy_not_found", body["code"])
		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, tn.inbox, row.ProjectID)
		assert.Equal(t, domain.IdentityStatusDiscovered, row.Status)
	})

	t.Run("dismiss with return_to_project_id answers 400 credential_policy_not_found", func(t *testing.T) {
		tn := newInboxTenant(t)
		ext := uid("agent")
		id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
		status, body := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
		require.Equal(t, http.StatusOK, status, "%v", body)
		onIdentityMove(t, id, deletePolicyOnMove)
		status, body = tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
		assert.Equal(t, http.StatusBadRequest, status, "%v", body)
		assert.Equal(t, "credential_policy_not_found", body["code"])
		row := onlyRow(t, tn.account, ext)
		assert.Equal(t, tn.a, row.ProjectID)
		assert.Equal(t, domain.IdentityStatusPending, row.Status)
	})
}

func TestDiscoveryInbox_RevertMergeKeepsSourceID(t *testing.T) {
	tn := newInboxTenant(t)
	ext := uid("agent")
	id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	status, body := tn.adoptInto(t, tn.inbox, id, map[string]any{"project_id": tn.a, "owner_user_id": "u"})
	require.Equal(t, http.StatusOK, status, "%v", body)
	stale := cloneInto(t, id, tn.inbox, domain.IdentityStatusDiscovered)
	require.Equal(t, "conn-1", stale.SourceID)
	_, err := testDB.NewUpdate().Table("identities").Set("source_id = NULL").Where("id = ?", id).Exec(context.Background())
	require.NoError(t, err)

	status, body = tn.call(t, tn.a, "/identities/"+id+"/dismiss", map[string]any{"return_to_project_id": tn.inbox})
	require.Equal(t, http.StatusOK, status, "%v", body)
	row := onlyRow(t, tn.account, ext)
	assert.Equal(t, id, row.ID)
	assert.Equal(t, "conn-1", row.SourceID, "the winner takes the merged row's connector")
}

func TestDiscoveryInbox_PatchCannotSetDiscovered(t *testing.T) {
	tn := newInboxTenant(t)
	ext := uid("agent")
	id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	resp := post(t, adminPath("/identities/"+id+"/adopt"), map[string]any{"owner_user_id": "u"}, tn.headers(tn.inbox))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	resp = doRequest(t, http.MethodPatch, adminPath("/identities/"+id), map[string]any{"status": "discovered"}, tn.headers(tn.inbox))
	got := decode(t, resp)
	// The update schema has no discovered status: only dismiss reverts an
	// adoption, with its merge of the agent's other discovered row.
	assert.Equal(t, http.StatusUnprocessableEntity, resp.StatusCode, "%v", got)
	row := onlyRow(t, tn.account, ext)
	assert.Equal(t, domain.IdentityStatusPending, row.Status)
	assert.Equal(t, "u", row.OwnerUserID)
}

// TestMigration080_PreflightListsTheAborts runs the read-only preflight query
// in 080's header over each kind of loser the migration aborts on.
func TestMigration080_PreflightListsTheAborts(t *testing.T) {
	up := readMigration(t, "080_identity_discovered_one_per_agent.up.sql")
	begin, end := strings.Index(up, "-- PREFLIGHT BEGIN\n"), strings.Index(up, "-- PREFLIGHT END")
	require.True(t, begin >= 0 && end > begin, "the header carries the preflight query")
	var query strings.Builder
	for _, line := range strings.Split(up[begin+len("-- PREFLIGHT BEGIN\n"):end], "\n") {
		query.WriteString(strings.TrimPrefix(line, "--   "))
		query.WriteString("\n")
	}
	preflight := strings.TrimSuffix(strings.TrimSpace(query.String()), ";")

	run := func(t *testing.T, seed func(ctx context.Context, tx bun.Tx, account string) string) (string, []string) {
		ctx := context.Background()
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(ctx, "DROP INDEX identities_discovered_account_origin_external_uq")
		require.NoError(t, err)
		account := uid("m080-pre")
		want := seed(ctx, tx, account)
		var found []string
		require.NoError(t, tx.NewRaw("SELECT loser_id::text FROM ("+preflight+") p WHERE account_id = ?", account).Scan(ctx, &found))
		// What the preflight lists is what the migration aborts on.
		_, upErr := tx.ExecContext(ctx, "SAVEPOINT up; "+up)
		if len(found) > 0 {
			assert.Error(t, upErr, "the migration aborts on what the preflight lists")
		} else {
			assert.NoError(t, upErr)
		}
		return want, found
	}

	for name, hold := range unmergeableLosers(t) {
		t.Run(name, func(t *testing.T) {
			want, found := run(t, func(ctx context.Context, tx bun.Tx, account string) string {
				now := time.Now().UTC()
				seedIdentity(t, ctx, tx, account, "p1", "dup", domain.IdentityStatusDiscovered, now, now)
				loser := seedIdentity(t, ctx, tx, account, "p2", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
				hold(ctx, tx, account, loser)
				// A clean duplicate group is not listed.
				seedIdentity(t, ctx, tx, account, "p1", "clean", domain.IdentityStatusDiscovered, now, now)
				seedIdentity(t, ctx, tx, account, "p2", "clean", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
				return loser.ID
			})
			assert.Equal(t, []string{want}, found)
		})
	}

	t.Run("a winner that is an approval channel", func(t *testing.T) {
		want, found := run(t, func(ctx context.Context, tx bun.Tx, account string) string {
			now := time.Now().UTC()
			winner := seedIdentity(t, ctx, tx, account, "p1", "dup", domain.IdentityStatusDiscovered, now, now)
			loser := seedIdentity(t, ctx, tx, account, "p2", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
			_, err := tx.ExecContext(ctx, "UPDATE identities SET sub_type = 'approval_channel', identity_type = 'service' WHERE id = ?", winner.ID)
			require.NoError(t, err)
			return loser.ID
		})
		assert.Equal(t, []string{want}, found)
	})

	t.Run("nothing to abort on lists nothing", func(t *testing.T) {
		_, found := run(t, func(ctx context.Context, tx bun.Tx, account string) string {
			now := time.Now().UTC()
			seedIdentity(t, ctx, tx, account, "p1", "dup", domain.IdentityStatusDiscovered, now, now)
			seedIdentity(t, ctx, tx, account, "p2", "dup", domain.IdentityStatusDiscovered, now.Add(-time.Minute), now)
			return ""
		})
		assert.Empty(t, found)
	})
}

// TestOAuthClient_LinkFollowsTheIdentitysProject: a client linked to an
// identity is written only while the identity is still in the tenant its
// link was checked in, even when a move commits between the check and the
// insert.
func TestOAuthClient_LinkFollowsTheIdentitysProject(t *testing.T) {
	ctx := context.Background()
	tn := newInboxTenant(t)
	ext := uid("agent")
	id := tn.ingest(t, tn.inbox, ext, nil)["identity"].(map[string]any)["id"].(string)
	svc := service.NewOAuthClientService(postgres.NewOAuthClientRepository(testDB))
	register := func(project string) (string, error) {
		clientID := uid("client")
		_, _, err := svc.RegisterClient(ctx, service.RegisterClientRequest{
			ClientID: clientID, Name: "linked", Confidential: true,
			IdentityID: id, IdentityAccountID: tn.account, IdentityProjectID: project,
		})
		return clientID, err
	}
	clientRows := func(clientID string) int {
		n, err := testDB.NewSelect().Table("oauth_clients").Where("client_id = ?", clientID).Count(ctx)
		require.NoError(t, err)
		return int(n)
	}

	t.Run("another project is refused", func(t *testing.T) {
		clientID, err := register(tn.a)
		assert.ErrorIs(t, err, service.ErrLinkedIdentityNotInTenant)
		assert.Zero(t, clientRows(clientID))
	})

	t.Run("a move that commits while the insert waits refuses it", func(t *testing.T) {
		tx, err := testDB.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = tx.Rollback() }()
		_, err = tx.ExecContext(ctx, "SELECT 1 FROM identities WHERE id = ? FOR UPDATE", id)
		require.NoError(t, err)

		type result struct {
			clientID string
			err      error
		}
		done := make(chan result, 1)
		go func() {
			clientID, err := register(tn.inbox)
			done <- result{clientID, err}
		}()
		select {
		case r := <-done:
			t.Fatalf("the insert did not wait for the move: %v", r.err)
		case <-time.After(300 * time.Millisecond):
		}
		uri, err := domain.BuildWIMSEURI(testWIMSE, tn.account, tn.a, domain.IdentityTypeAgent, ext)
		require.NoError(t, err)
		_, err = tx.ExecContext(ctx, "UPDATE identities SET project_id = ?, wimse_uri = ? WHERE id = ?", tn.a, uri, id)
		require.NoError(t, err)
		require.NoError(t, tx.Commit())

		r := <-done
		assert.ErrorIs(t, r.err, service.ErrLinkedIdentityNotInTenant)
		assert.Zero(t, clientRows(r.clientID))
	})

	t.Run("the identity's own project links it", func(t *testing.T) {
		clientID, err := register(tn.a)
		require.NoError(t, err)
		assert.Equal(t, 1, clientRows(clientID))
	})
}
