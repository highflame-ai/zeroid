package integration_test

import (
	"context"
	"database/sql"
	"io/fs"
	"net/http"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// Obtaining any credential for an approval channel (an identity with sub_type
// approval_channel) requires a request marked with
// zeroid.WithTrustedApprovalChannelWrite: API keys, key rotation, public keys,
// OAuth clients and client secrets. No scope makes an identity an approval
// channel, and ciba:approve is an ordinary scope: minted from any credential
// whose ceiling lists it, like any other scope.

// channelScope is the scope the approval channels in these tests hold. Any
// scope would do: none is special.
const channelScope = "channel:resolve"

type channelIdentity struct {
	ID         string
	ExternalID string
	WIMSEURI   string
	APIKey     string
}

// registerChannel registers an approval channel (sub_type approval_channel,
// holding channelScope) as a trusted write.
func registerChannel(t *testing.T) channelIdentity {
	t.Helper()
	ext := uid("chan")
	resp := post(t, adminPath("/agents/register"), map[string]any{
		"name": ext, "external_id": ext, "identity_type": "service", "created_by": "test-user",
		"sub_type": "approval_channel", "allowed_scopes": []string{channelScope},
	}, channelWriteHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	out := decode(t, resp)
	ident, _ := out["identity"].(map[string]any)
	key, _ := out["api_key"].(string)
	require.NotEmpty(t, key)
	return channelIdentity{
		ID: ident["id"].(string), ExternalID: ext, WIMSEURI: ident["wimse_uri"].(string), APIKey: key,
	}
}

// registerPlainServiceIdentity registers a service identity that is no
// approval channel, as an ordinary (untrusted) write.
func registerPlainServiceIdentity(t *testing.T) channelIdentity {
	t.Helper()
	ext := uid("svc-plain")
	resp := post(t, adminPath("/agents/register"), map[string]any{
		"name": ext, "external_id": ext, "identity_type": "service", "created_by": "test-user",
	}, adminHeaders())
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	out := decode(t, resp)
	ident, _ := out["identity"].(map[string]any)
	key, _ := out["api_key"].(string)
	return channelIdentity{
		ID: ident["id"].(string), ExternalID: ext, WIMSEURI: ident["wimse_uri"].(string), APIKey: key,
	}
}

func untrustedKeyHeaders() map[string]string {
	h := adminHeaders()
	h["X-User-ID"] = "test-user"
	return h
}

func trustedKeyHeaders() map[string]string {
	h := channelWriteHeaders()
	h["X-User-ID"] = "test-user"
	return h
}

func createKeyFor(t *testing.T, identityID string, headers map[string]string) *http.Response {
	t.Helper()
	return post(t, adminPath("/api-keys"), map[string]any{"name": uid("k"), "identity_id": identityID}, headers)
}

func apiKeyFrom(t *testing.T, resp *http.Response) string {
	t.Helper()
	require.Equal(t, http.StatusCreated, resp.StatusCode)
	body := decode(t, resp)
	key, _ := body["key"].(string)
	require.NotEmpty(t, key, "%v", body)
	return key
}

// requireScopeMinted checks a token response is a token carrying scope.
func requireScopeMinted(t *testing.T, resp *http.Response, scope string) {
	t.Helper()
	body := decode(t, resp)
	require.Equal(t, http.StatusOK, resp.StatusCode, "%v", body)
	got, _ := body["scope"].(string)
	require.Contains(t, strings.Fields(got), scope)
}

// requireClientError checks a response is a 4xx refusal.
func requireClientError(t *testing.T, resp *http.Response) {
	t.Helper()
	body := decode(t, resp)
	require.GreaterOrEqual(t, resp.StatusCode, 400, "%v", body)
	require.Less(t, resp.StatusCode, 500, "%v", body)
}

func jwtBearerScope(t *testing.T, assertion, scope string) *http.Response {
	t.Helper()
	return post(t, "/oauth2/token", map[string]any{
		"grant_type": "urn:ietf:params:oauth:grant-type:jwt-bearer",
		"assertion":  assertion, "scope": scope,
	}, nil)
}

func clientCredentialsScope(t *testing.T, clientID, secret, scope string) *http.Response {
	t.Helper()
	return post(t, "/oauth2/token", map[string]any{
		"grant_type": "client_credentials", "client_id": clientID, "client_secret": secret,
		"scope": scope, "account_id": testAccountID, "project_id": testProjectID,
	}, nil)
}

// registerClient registers a confidential client_credentials client with
// scopes, channelScope when none are given.
func registerClient(t *testing.T, clientID, identityID string, headers map[string]string, scopes ...string) *http.Response {
	t.Helper()
	if len(scopes) == 0 {
		scopes = []string{channelScope}
	}
	body := map[string]any{
		"client_id": clientID, "name": clientID, "confidential": true,
		"grant_types": []string{"client_credentials"}, "scopes": scopes,
	}
	if identityID != "" {
		body["identity_id"] = identityID
	}
	return post(t, adminPath("/oauth/clients"), body, headers)
}

func TestApprovalChannelCredentialsRequireTrustedContext(t *testing.T) {
	t.Run("API key for an approval channel", func(t *testing.T) {
		ch := registerChannel(t)
		requireForbidden(t, createKeyFor(t, ch.ID, untrustedKeyHeaders()), "untrusted key")

		key := apiKeyFrom(t, createKeyFor(t, ch.ID, trustedKeyHeaders()))
		requireScopeMinted(t, mintAPIKeyScope(t, key, channelScope), channelScope)
	})

	t.Run("key rotation", func(t *testing.T) {
		ch := registerChannel(t)
		requireForbidden(t, post(t, adminPath("/agents/registry/"+ch.ID+"/rotate-key"), nil, adminHeaders()), "untrusted rotate")
		// A refused rotation leaves the existing key in place.
		requireScopeMinted(t, mintAPIKeyScope(t, ch.APIKey, channelScope), channelScope)

		resp := post(t, adminPath("/agents/registry/"+ch.ID+"/rotate-key"), nil, channelWriteHeaders())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		key, _ := decode(t, resp)["api_key"].(string)
		require.NotEmpty(t, key)
		requireScopeMinted(t, mintAPIKeyScope(t, key, channelScope), channelScope)
	})

	t.Run("public key on agent update", func(t *testing.T) {
		ch := registerChannel(t)
		k := generateKey(t)
		body := map[string]any{"public_key_pem": ecPublicKeyPEM(t, k)}
		requireForbidden(t, doRequest(t, http.MethodPatch, adminPath("/agents/registry/"+ch.ID), body, adminHeaders()), "untrusted agent update")
		requireForbidden(t, doRequest(t, http.MethodPatch, adminPath("/identities/"+ch.ID), body, adminHeaders()), "untrusted identity update")
		// Neither refused write stored the key, so it authenticates nothing.
		requireClientError(t, jwtBearerScope(t, buildAssertion(t, k, ch.WIMSEURI), channelScope))

		resp := doRequest(t, http.MethodPatch, adminPath("/agents/registry/"+ch.ID), body, channelWriteHeaders())
		require.Equal(t, http.StatusOK, resp.StatusCode)
		_ = resp.Body.Close()
		requireScopeMinted(t, jwtBearerScope(t, buildAssertion(t, k, ch.WIMSEURI), channelScope), channelScope)
	})

	t.Run("self-service public key", func(t *testing.T) {
		// POST /agents/self/public-key stores the key through
		// IdentityService.SetPublicKey after verifying the key proofs.
		svc := service.NewIdentityService(postgres.NewIdentityRepository(testDB),
			service.NewCredentialPolicyService(postgres.NewCredentialPolicyRepository(testDB)), nil, nil, nil, "")
		ctx := context.Background()

		ch := registerChannel(t)
		pub := ecPublicKeyPEM(t, generateKey(t))
		_, err := svc.SetPublicKey(ctx, ch.ID, testAccountID, testProjectID, "", pub)
		require.ErrorIs(t, err, service.ErrApprovalChannelWriteNotTrusted)

		updated, err := svc.SetPublicKey(service.WithTrustedApprovalChannelWrite(ctx), ch.ID, testAccountID, testProjectID, "", pub)
		require.NoError(t, err)
		require.True(t, updated.PublicKeyChannelTrusted)

		plain := registerPlainServiceIdentity(t)
		updated, err = svc.SetPublicKey(ctx, plain.ID, testAccountID, testProjectID, "", pub)
		require.NoError(t, err)
		require.False(t, updated.PublicKeyChannelTrusted)
	})

	t.Run("OAuth client whose client_id names an approval channel", func(t *testing.T) {
		ch := registerChannel(t)
		requireForbidden(t, registerClient(t, ch.ExternalID, "", adminHeaders()), "untrusted client")

		resp := registerClient(t, ch.ExternalID, "", channelWriteHeaders())
		body := decode(t, resp)
		require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
		secret, _ := body["client_secret"].(string)
		requireScopeMinted(t, clientCredentialsScope(t, ch.ExternalID, secret, channelScope), channelScope)

		// Rotating that client's secret is a trusted write too.
		client, _ := body["client"].(map[string]any)
		id, _ := client["id"].(string)
		require.NotEmpty(t, id)
		// The client is unlinked, so it is the operator's to manage: rotate it
		// with no tenant in context.
		requireForbidden(t, post(t, adminPath("/oauth/clients/"+id+"/rotate-secret"), nil, nil), "untrusted rotate-secret")
		rot := post(t, adminPath("/oauth/clients/"+id+"/rotate-secret"), nil, operatorChannelWriteHeaders())
		require.Equal(t, http.StatusOK, rot.StatusCode)
		_ = rot.Body.Close()
	})

	t.Run("OAuth client bound to an approval channel", func(t *testing.T) {
		ch := registerChannel(t)
		requireForbidden(t, registerClient(t, uid("cc-chan"), ch.ID, adminHeaders()), "untrusted bound client")
	})
}

// TestCIBAApproveMintsLikeAnyScope pins that ciba:approve is an ordinary
// scope. Listing it, by an ordinary write, makes no identity an approval
// channel, so its credentials need no trusted mark, and every credential the
// identity holds mints it, however and whenever that credential was written:
// an API key, a public key and an OAuth client all written before the scope
// was listed, and a key written after.
func TestCIBAApproveMintsLikeAnyScope(t *testing.T) {
	plain := registerPlainServiceIdentity(t)

	k := generateKey(t)
	resp := doRequest(t, http.MethodPatch, adminPath("/agents/registry/"+plain.ID),
		map[string]any{"public_key_pem": ecPublicKeyPEM(t, k)}, adminHeaders())
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()

	cr := registerClient(t, plain.ExternalID, "", adminHeaders(), "ciba:approve")
	cb := decode(t, cr)
	require.Equal(t, http.StatusCreated, cr.StatusCode, "%v", cb)
	secret, _ := cb["client_secret"].(string)

	up := doRequest(t, http.MethodPatch, adminPath("/identities/"+plain.ID),
		map[string]any{"allowed_scopes": []string{"ciba:approve"}}, adminHeaders())
	upBody := decode(t, up)
	require.Equal(t, http.StatusOK, up.StatusCode, "an ordinary write may list it: %v", upBody)
	require.NotEqual(t, "approval_channel", upBody["sub_type"], "listing it makes no approval channel")

	requireScopeMinted(t, mintAPIKeyScope(t, plain.APIKey, "ciba:approve"), "ciba:approve")
	requireScopeMinted(t, jwtBearerScope(t, buildAssertion(t, k, plain.WIMSEURI), "ciba:approve"), "ciba:approve")
	requireScopeMinted(t, clientCredentialsScope(t, plain.ExternalID, secret, "ciba:approve"), "ciba:approve")

	// It is no approval channel, so a new key needs no trusted mark.
	key := apiKeyFrom(t, createKeyFor(t, plain.ID, untrustedKeyHeaders()))
	requireScopeMinted(t, mintAPIKeyScope(t, key, "ciba:approve"), "ciba:approve")

	// Its ceiling bounds it as any ceiling does: a scope it does not list is
	// refused.
	requireClientError(t, mintAPIKeyScope(t, key, "tools:write"))
}

// TestApprovalChannelCredentialMarkerMigration applies migration 053's down
// and up scripts inside a transaction that is rolled back.
func TestApprovalChannelCredentialMarkerMigration(t *testing.T) {
	ctx := context.Background()
	const name = "053_approval_channel_credential_marker"
	up, err := fs.ReadFile(zeroid.MigrationFiles(), name+".up.sql")
	require.NoError(t, err)
	down, err := fs.ReadFile(zeroid.MigrationFiles(), name+".down.sql")
	require.NoError(t, err)

	countColumns := func(tx bun.Tx) int {
		var n int
		require.NoError(t, tx.QueryRowContext(ctx,
			`SELECT count(*) FROM information_schema.columns
			 WHERE (table_name = 'service_keys' AND column_name = 'channel_trusted')
			    OR (table_name = 'oauth_clients' AND column_name = 'channel_trusted')
			    OR (table_name = 'identities' AND column_name = 'public_key_channel_trusted')`).Scan(&n))
		return n
	}

	tx, err := testDB.BeginTx(ctx, &sql.TxOptions{})
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	require.Equal(t, 3, countColumns(tx), "migration must be applied by the suite")
	_, err = tx.ExecContext(ctx, string(down))
	require.NoError(t, err)
	require.Equal(t, 0, countColumns(tx), "down must drop every column")
	_, err = tx.ExecContext(ctx, string(up))
	require.NoError(t, err)
	require.Equal(t, 3, countColumns(tx), "up must add every column")
}

// requireUnauthorizedClient checks a token response is 400 unauthorized_client.
func requireUnauthorizedClient(t *testing.T, resp *http.Response) {
	t.Helper()
	body := decode(t, resp)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, "%v", body)
	assert.Equal(t, "unauthorized_client", body["error"], "%v", body)
}

func clientSecretFrom(t *testing.T, resp *http.Response) string {
	t.Helper()
	body := decode(t, resp)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "%v", body)
	secret, _ := body["client_secret"].(string)
	require.NotEmpty(t, secret)
	return secret
}

// An approval channel's token comes only from a client registered as its
// channel (a trusted write). The embedder recognises a channel by its
// identity alone, so without this an untrusted client could mint a token it
// accepts as the channel.
func TestApprovalChannelTokenNeedsItsTrustedClient(t *testing.T) {
	t.Run("another tenant's unlinked client named like the channel is refused", func(t *testing.T) {
		ch := registerChannel(t)
		// The client registration checks only the caller's own tenant, so a
		// caller in another tenant can register this client_id. The token
		// request then names the channel's tenant.
		other := map[string]string{"X-Account-ID": "acct-other-tenant", "X-Project-ID": "proj-other-tenant"}
		secret := clientSecretFrom(t, registerClient(t, ch.ExternalID, "", other))
		requireUnauthorizedClient(t, clientCredentialsScope(t, ch.ExternalID, secret, channelScope))
	})

	t.Run("an untrusted client in the channel's tenant is refused at registration", func(t *testing.T) {
		ch := registerChannel(t)
		requireForbidden(t, registerClient(t, ch.ExternalID, "", adminHeaders()), "untrusted client for a channel")
	})

	t.Run("the channel's trusted client mints", func(t *testing.T) {
		ch := registerChannel(t)
		secret := clientSecretFrom(t, registerClient(t, ch.ExternalID, "", channelWriteHeaders()))
		requireScopeMinted(t, clientCredentialsScope(t, ch.ExternalID, secret, channelScope), channelScope)
	})
}
