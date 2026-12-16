package integration_test

// A workload issuer row's accepted_audience: one further aud value, for a
// platform that cannot mint a token for a chosen audience (its tokens name
// the platform's own tenant, such as a workspace id). Here the mock cluster
// stands in for that platform.

import (
	"context"
	"maps"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// platformAudience is the aud a platform that cannot set one puts in its
// tokens: its tenant's id.
const platformAudience = "1234567890123456"

func (w *workloadFed) patchRow(t *testing.T, patch map[string]any, headers map[string]string) (int, map[string]any) {
	t.Helper()
	return w.f.call(t, http.MethodPatch, "/external-issuers/"+w.rowID, patch, headers)
}

func TestWorkloadAcceptedAudience(t *testing.T) {
	w := newWorkloadFed(t)
	setter := maps.Clone(w.tn.headers)
	setter["X-User-ID"] = "setter@" + w.tn.account
	clearer := maps.Clone(w.tn.headers)
	clearer["X-User-ID"] = "clearer@" + w.tn.account

	t.Run("a row without it refuses the platform's audience", func(t *testing.T) {
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": platformAudience}), nil)
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "invalid client credentials")
	})

	t.Run("a row that lists it in audiences instead still refuses it", func(t *testing.T) {
		status, body := w.patchRow(t, map[string]any{"audiences": []string{federationIssuer, platformAudience}}, w.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		t.Cleanup(func() { _, _ = w.patchRow(t, map[string]any{"audiences": []string{federationIssuer}}, w.tn.headers) })
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": platformAudience}), nil)
		requireRefused(t, resp, "invalid_client")
		assert.Contains(t, resp.RawBody, "this server's issuer or token endpoint")
	})

	// The value rules are domain's (TestExternalIssuerValidate_AcceptedAudience);
	// here, only that a refusal maps to 400 and stores nothing.
	t.Run("a value that is not one exact audience is refused", func(t *testing.T) {
		status, body := w.patchRow(t, map[string]any{"accepted_audience": "tenant-*"}, w.tn.headers)
		assert.Equal(t, http.StatusBadRequest, status, "%v", body)
		assert.Equal(t, "invalid_accepted_audience", body["code"])
		status, body = w.f.call(t, http.MethodGet, "/external-issuers/"+w.rowID, nil, w.tn.headers)
		require.Equal(t, http.StatusOK, status)
		assert.Equal(t, "", body["accepted_audience"], "nothing was stored")
		assert.Equal(t, "", body["accepted_audience_updated_by"])
		assert.Nil(t, body["accepted_audience_updated_at"])
	})

	// Minted before the row accepts its audience and never spent: a refusal
	// at the audience check comes before the single-use store.
	held := w.assertion(t, map[string]any{"aud": platformAudience})
	requireRefused(t, w.clientCredentials(t, held, nil), "invalid_client")

	t.Run("setting it is stamped with who set it", func(t *testing.T) {
		status, body := w.patchRow(t, map[string]any{"accepted_audience": platformAudience}, setter)
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.Equal(t, platformAudience, body["accepted_audience"])
		assert.Equal(t, "setter@"+w.tn.account, body["accepted_audience_updated_by"])
		assert.NotEmpty(t, body["accepted_audience_updated_at"])
		assert.Equal(t, "setter@"+w.tn.account, body["updated_by"])
		assert.Equal(t, "", body["first_contact_updated_by"], "first contact was not changed")
	})

	t.Run("the configured aud is accepted on that row", func(t *testing.T) {
		resp := w.clientCredentials(t, held, nil)
		require.Equal(t, http.StatusOK, resp.StatusCode, "the same token, refused before: %s", resp.RawBody)
		claims := decodeJWTPayload(t, resp.AccessToken)
		assert.Equal(t, w.wimse, claims["sub"])
		assert.Equal(t, "federated_assertion", claims["client_auth"])
		replay := w.clientCredentials(t, held, nil)
		requireRefused(t, replay, "invalid_client")
		assert.Contains(t, replay.RawBody, "replay", "still single use")
	})

	t.Run("this server's own audiences are still accepted", func(t *testing.T) {
		for _, aud := range []string{federationIssuer, federationIssuer + "/oauth2/token"} {
			resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": aud}), nil)
			assert.Equal(t, http.StatusOK, resp.StatusCode, "aud %q: %s", aud, resp.RawBody)
		}
	})

	t.Run("aud must still be single-valued", func(t *testing.T) {
		for _, aud := range [][]string{{platformAudience, federationIssuer}, {platformAudience, "https://elsewhere.example"}} {
			resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": aud}), nil)
			requireRefused(t, resp, "invalid_client")
			assert.Contains(t, resp.RawBody, "exactly one audience", "aud %v", aud)
		}
	})

	t.Run("any other aud is still refused", func(t *testing.T) {
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": "6543210987654321"}), nil)
		requireRefused(t, resp, "invalid_client")
	})

	t.Run("an unbound agent is discovered under first contact", func(t *testing.T) {
		status, body := w.patchRow(t, map[string]any{"first_contact": "discover", "first_contact_project_id": w.tn.project}, w.tn.headers)
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.Equal(t, "setter@"+w.tn.account, body["accepted_audience_updated_by"], "a first-contact change leaves the stamp")
		t.Cleanup(func() { _, _ = w.patchRow(t, map[string]any{"first_contact": "off"}, w.tn.headers) })
		sub := "system:serviceaccount:agents:" + uid("sa")
		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"sub": sub, "aud": platformAudience}), nil)
		requireRefused(t, resp, "invalid_grant")
		assert.Contains(t, resp.RawBody, "agent identity is discovered")
		bindings := bindingsFor(t, w.f, w.tn, w.rowID, sub)
		require.Len(t, bindings, 1)
		assert.Equal(t, false, bindings[0]["enabled"])
	})

	t.Run("the proof of control refuses it as a challenge", func(t *testing.T) {
		status, body := w.f.call(t, http.MethodPost, "/external-issuers/"+w.rowID+"/verify-workload-token", map[string]any{
			"token": w.assertion(t, map[string]any{"aud": platformAudience}), "audience": platformAudience,
		}, w.tn.headers)
		assert.Equal(t, http.StatusUnprocessableEntity, status, "%v", body)
		assert.Equal(t, "audience_not_a_challenge", body["code"])
	})

	// The platform token proof shares the sign-in grant's single-use store:
	// a proof token never signs in, and a sign-in token is never a proof.
	t.Run("a fresh platform token proves the row, once", func(t *testing.T) {
		prove := func(tok string) (int, map[string]any) {
			return w.f.call(t, http.MethodPost, "/external-issuers/"+w.rowID+"/verify-workload-token",
				map[string]any{"token": tok, "mode": "platform_token"}, w.tn.headers)
		}
		proof := w.assertion(t, map[string]any{"aud": platformAudience})
		status, body := prove(proof)
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.Equal(t, w.rowID, body["issuer_id"])

		status, body = prove(proof)
		assert.Equal(t, http.StatusUnprocessableEntity, status, "%v", body)
		assert.Equal(t, "token_already_used", body["code"])
		replay := w.clientCredentials(t, proof, nil)
		requireRefused(t, replay, "invalid_client")
		assert.Contains(t, replay.RawBody, "replay", "a proof token never signs in")

		signedIn := w.assertion(t, map[string]any{"aud": platformAudience})
		require.Equal(t, http.StatusOK, w.clientCredentials(t, signedIn, nil).StatusCode)
		status, body = prove(signedIn)
		assert.Equal(t, http.StatusUnprocessableEntity, status, "%v", body)
		assert.Equal(t, "token_already_used", body["code"], "a sign-in token is never a proof")

		status, body = prove(w.assertion(t, map[string]any{"aud": federationIssuer}))
		assert.Equal(t, http.StatusUnprocessableEntity, status, "%v", body)
		assert.Equal(t, "audience_mismatch", body["code"])
	})

	t.Run("the issuer's audit documents carry it", func(t *testing.T) {
		var rows []fcAuditRow
		err := testDB.NewSelect().Table("identity_audit_logs").
			Column("caller_user_id", "table_name", "action", "old_data", "new_data").
			Where("table_name = 'external_issuers'").Where("new_data->>'id' = ?", w.rowID).
			Where("new_data->>'accepted_audience' = ?", platformAudience).
			Where("old_data->>'accepted_audience' = ''").Scan(context.Background(), &rows)
		require.NoError(t, err)
		require.Len(t, rows, 1, "the one update that set it")
		assert.Equal(t, "setter@"+w.tn.account, rows[0].Caller)
		assert.Equal(t, "UPDATE_EXTERNAL_ISSUER", rows[0].Action)
	})

	t.Run("an empty string clears it, and the platform's audience is refused again", func(t *testing.T) {
		status, body := w.patchRow(t, map[string]any{"accepted_audience": ""}, clearer)
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.Equal(t, "", body["accepted_audience"])
		assert.Equal(t, "clearer@"+w.tn.account, body["accepted_audience_updated_by"], "clearing is stamped too")

		resp := w.clientCredentials(t, w.assertion(t, map[string]any{"aud": platformAudience}), nil)
		requireRefused(t, resp, "invalid_client")
		resp = w.clientCredentials(t, w.assertion(t, nil), nil)
		assert.Equal(t, http.StatusOK, resp.StatusCode, "the row otherwise works as before: %s", resp.RawBody)

		n, err := testDB.NewSelect().Table("identity_audit_logs").
			Where("table_name = 'external_issuers'").Where("new_data->>'id' = ?", w.rowID).
			Where("old_data->>'accepted_audience' = ?", platformAudience).
			Where("new_data->>'accepted_audience' = ''").Where("caller_user_id = ?", "clearer@"+w.tn.account).
			Count(context.Background())
		require.NoError(t, err)
		assert.EqualValues(t, 1, n, "the clear is audited")
	})

	t.Run("an unchanged value keeps the stamp", func(t *testing.T) {
		status, body := w.patchRow(t, map[string]any{"display_name": "Renamed", "accepted_audience": ""}, setter)
		require.Equal(t, http.StatusOK, status, "%v", body)
		assert.Equal(t, "clearer@"+w.tn.account, body["accepted_audience_updated_by"])
	})

	// A patch that sets only accepted_audience would otherwise skip the row's
	// validation; the create path is domain's (TestExternalIssuerValidate_AcceptedAudience).
	t.Run("a person row refuses it on PATCH and in the database", func(t *testing.T) {
		status, body := w.f.call(t, http.MethodPost, "/external-issuers", map[string]any{
			"kind": "person", "issuer": w.f.idp.OktaIssuer(), "claim_mapping": map[string]string{"user_id": "sub"},
		}, w.tn.headers)
		require.Equal(t, http.StatusCreated, status, "%v", body)
		rowID := body["id"].(string)
		got, present := body["accepted_audience"]
		assert.True(t, present, "always returned")
		assert.Equal(t, "", got)

		status, body = w.f.call(t, http.MethodPatch, "/external-issuers/"+rowID, map[string]any{"accepted_audience": platformAudience}, w.tn.headers)
		assert.Equal(t, http.StatusBadRequest, status, "%v", body)
		assert.Equal(t, "invalid_accepted_audience", body["code"])

		_, err := testDB.NewUpdate().Table("external_issuers").Set("accepted_audience = ?", platformAudience).
			Where("id = ?", rowID).Exec(context.Background())
		require.Error(t, err)
		assert.Contains(t, err.Error(), "external_issuers_accepted_audience_check")
	})
}

// The Workload Authorization Grant verifies its assertion under the same
// row, so it accepts the row's accepted_audience too.
func TestWorkloadAuthorizationGrant_AcceptedAudience(t *testing.T) {
	w := newWAGFed(t)
	resp := redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"aud": platformAudience}), nil)
	requireRefused(t, resp, "invalid_grant")

	status, body := w.patchRow(t, map[string]any{"accepted_audience": platformAudience}, w.tn.headers)
	require.Equal(t, http.StatusOK, status, "%v", body)
	resp = redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"aud": platformAudience}), nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "body=%s", resp.RawBody)
	assert.Equal(t, w.wimse, decodeJWTPayload(t, resp.AccessToken)["sub"])

	resp = redeemWAG(t, w.f, mintWAG(t, w.f, w.sub, map[string]any{"aud": []string{platformAudience, federationIssuer}}), nil)
	requireRefused(t, resp, "invalid_grant")
	assert.Contains(t, resp.RawBody, "exactly one audience")
}
