package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
)

// Introspection (RFC 7662) and revocation (RFC 7009) by caller class: a public
// client (client_id, no secret), a confidential client, an anonymous caller
// and a trusted internal service, on tokens issued to the caller or to
// someone else, access and refresh, bearer and DPoP-bound.
//
//	go test ./tests/integration/ -run 'TestTokenInspectionCaller' -count=1

const inspectionTrustedService = "inspection-test-svc"

// publicClientTokens runs testMCPClientID's authorization_code exchange and
// returns its access and refresh tokens. With dpopKey set, the exchange
// carries a proof, so both tokens are bound to that key.
func publicClientTokens(t *testing.T, dpopKey *ecdsa.PrivateKey) (access, refresh string) {
	t.Helper()
	verifier, challenge := buildPKCEPair(t)
	code := buildAuthCode(t, testMCPClientID, uid("user"), testRedirectURI, challenge, nil)
	var headers map[string]string
	if dpopKey != nil {
		headers = map[string]string{"DPoP": buildDPoPProof(t, dpopKey, http.MethodPost, testServer.URL+"/oauth2/token", uuid.NewString())}
	}
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type":    "authorization_code",
		"client_id":     testMCPClientID,
		"code":          code,
		"code_verifier": verifier,
		"redirect_uri":  testRedirectURI,
	}, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	tok := decode(t, resp)
	access, _ = tok["access_token"].(string)
	refresh, _ = tok["refresh_token"].(string)
	require.NotEmpty(t, access)
	require.NotEmpty(t, refresh)
	return access, refresh
}

// foreignToken mints an access token for a confidential client, so it is not
// testMCPClientID's, and returns it with that client.
func foreignToken(t *testing.T) (string, oauthClientResp) {
	t.Helper()
	agentID := uid("inspect-foreign")
	registerIdentity(t, agentID, []string{"data:read"})
	client := registerOAuthClient(t, agentID, []string{"data:read"})
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type":    "client_credentials",
		"account_id":    testAccountID,
		"project_id":    testProjectID,
		"client_id":     client.ClientID,
		"client_secret": client.ClientSecret,
		"scope":         "data:read",
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)["access_token"].(string), client
}

func activeByConfidential(t *testing.T, token string, client oauthClientResp) bool {
	t.Helper()
	resp := post(t, "/oauth2/token/introspect", map[string]any{
		"token": token, "client_id": client.ClientID, "client_secret": client.ClientSecret,
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)["active"] == true
}

func revokeAs(t *testing.T, body map[string]any, headers map[string]string) {
	t.Helper()
	resp := post(t, "/oauth2/token/revoke", body, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode, "RFC 7009 §2.2: the revocation answers 200")
	_ = resp.Body.Close()
}

// revokeProof is the DPoP header of a revocation at baseURL proving key.
func revokeProof(t *testing.T, baseURL string, key *ecdsa.PrivateKey) map[string]string {
	t.Helper()
	return map[string]string{"DPoP": buildDPoPProof(t, key, http.MethodPost, baseURL+"/oauth2/token/revoke", uuid.NewString())}
}

// revokeRefusedForProof sends a revocation that must answer invalid_dpop_proof.
func revokeRefusedForProof(t *testing.T, body map[string]any, headers map[string]string, msg string) {
	t.Helper()
	resp := post(t, "/oauth2/token/revoke", body, headers)
	require.Equal(t, http.StatusBadRequest, resp.StatusCode, msg)
	got := decode(t, resp)
	assert.Equal(t, "invalid_dpop_proof", got["error"], msg)
	assert.NotEqual(t, true, got["revoked"], msg)
}

func useLegacyPublicClientInspection(t *testing.T) {
	t.Helper()
	testZeroIDServer.SetLegacyPublicClientInspection(true)
	t.Cleanup(func() { testZeroIDServer.SetLegacyPublicClientInspection(false) })
}

func allowInspectionTrustedService(t *testing.T) {
	t.Helper()
	testZeroIDServer.SetInspectionTrustedServices([]string{inspectionTrustedService})
	t.Cleanup(func() { testZeroIDServer.SetInspectionTrustedServices(nil) })
}

func TestTokenInspectionCaller_PublicClientIntrospectionRefused(t *testing.T) {
	token, client := foreignToken(t)
	own, _ := publicClientTokens(t, nil)

	for name, tok := range map[string]string{"foreign": token, "own": own} {
		resp := post(t, "/oauth2/token/introspect", map[string]any{"token": tok, "client_id": testMCPClientID}, nil)
		require.Equal(t, http.StatusUnauthorized, resp.StatusCode, name)
		body := decode(t, resp)
		assert.Equal(t, "invalid_client", body["error"], name)
		assert.NotContains(t, body, "active", name)
	}

	// A confidential client and the anonymous internal path are unchanged.
	assert.True(t, activeByConfidential(t, token, client))
	assert.Equal(t, true, introspect(t, token)["active"])
}

func TestTokenInspectionCaller_PublicClientIntrospectionLegacy(t *testing.T) {
	useLegacyPublicClientInspection(t)
	token, _ := foreignToken(t)
	resp := post(t, "/oauth2/token/introspect", map[string]any{"token": token, "client_id": testMCPClientID}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, true, decode(t, resp)["active"])
}

// The request shapes a public caller could try to slip past the rule with.
func TestTokenInspectionCaller_PublicClientRequestShapes(t *testing.T) {
	token, conf := foreignToken(t)
	basic := func(id, secret string) map[string]string {
		return map[string]string{"Authorization": "Basic " + base64.StdEncoding.EncodeToString([]byte(id+":"+secret))}
	}

	cases := []struct {
		name    string
		form    url.Values
		headers map[string]string
	}{
		{"form body", url.Values{"token": {token}, "client_id": {testMCPClientID}}, nil},
		{"duplicate client_id", url.Values{"token": {token}, "client_id": {testMCPClientID, testMCPClientID}}, nil},
		{"case-variant client_id", url.Values{"token": {token}, "client_id": {testMCPClientID}, "Client_ID": {testMCPClientID}}, nil},
		{"Basic with an empty secret", url.Values{"token": {token}}, basic(testMCPClientID, "")},
		{"Basic with an empty secret and the body client_id", url.Values{"token": {token}, "client_id": {testMCPClientID}}, basic(testMCPClientID, "")},
		{"Basic confidential, body client_id differs", url.Values{"token": {token}, "client_id": {testMCPClientID}}, basic(conf.ClientID, conf.ClientSecret)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			resp := postFormWithHeaders(t, "/oauth2/token/introspect", tc.form, tc.headers)
			body := decode(t, resp)
			assert.NotEqual(t, http.StatusOK, resp.StatusCode, "a public caller must not get an introspection answer")
			assert.NotContains(t, body, "active")
		})
	}

	// Basic with a real secret stays on the confidential path.
	resp := postFormWithHeaders(t, "/oauth2/token/introspect", url.Values{"token": {token}}, basic(conf.ClientID, conf.ClientSecret))
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, true, decode(t, resp)["active"])
}

func TestTokenInspectionCaller_TrustedService(t *testing.T) {
	token, client := foreignToken(t)
	trusted := map[string]string{testTrustedServiceHeader: inspectionTrustedService}
	testZeroIDServer.SetRequireTokenInspectionAuth(true)
	t.Cleanup(func() { testZeroIDServer.SetRequireTokenInspectionAuth(false) })

	// Not on the allowlist: vouched for by the validator, still anonymous.
	resp := post(t, "/oauth2/token/introspect", map[string]any{"token": token}, trusted)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode, "the validator alone does not open introspection")
	_ = resp.Body.Close()

	allowInspectionTrustedService(t)
	for _, legacy := range []bool{false, true} {
		testZeroIDServer.SetLegacyPublicClientInspection(legacy)
		resp = post(t, "/oauth2/token/introspect", map[string]any{"token": token}, trusted)
		require.Equal(t, http.StatusOK, resp.StatusCode, "legacy=%v", legacy)
		body := decode(t, resp)
		assert.Equal(t, true, body["active"], "legacy=%v", legacy)
		assert.Equal(t, client.ClientID, body["client_id"], "a trusted service gets the full answer")
	}
	testZeroIDServer.SetLegacyPublicClientInspection(false)

	// A different service name is not on the list.
	resp = post(t, "/oauth2/token/introspect", map[string]any{"token": token},
		map[string]string{testTrustedServiceHeader: "some-other-svc"})
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()

	// A client credential selects the client path: a public client_id is
	// refused even with the trusted mark.
	resp = post(t, "/oauth2/token/introspect", map[string]any{"token": token, "client_id": testMCPClientID}, trusted)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()

	// The trusted path is introspection only: revocation stays refused.
	resp = post(t, "/oauth2/token/revoke", map[string]any{"token": token}, trusted)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	_ = resp.Body.Close()
	assert.True(t, activeByConfidential(t, token, client))
}

func TestTokenInspectionCaller_PublicClientRevokesOwnTokensOnly(t *testing.T) {
	foreign, client := foreignToken(t)

	// Another client's access token: 200, nothing revoked.
	revokeAs(t, map[string]any{"token": foreign, "client_id": testMCPClientID}, nil)
	assert.True(t, activeByConfidential(t, foreign, client), "a public client must not revoke another client's access token")

	// Same through the form body.
	resp := postFormWithHeaders(t, "/oauth2/token/revoke", url.Values{"token": {foreign}, "client_id": {testMCPClientID}}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	_ = resp.Body.Close()
	assert.True(t, activeByConfidential(t, foreign, client))

	// Its own access token is revoked.
	access, _ := publicClientTokens(t, nil)
	revokeAs(t, map[string]any{"token": access, "client_id": testMCPClientID}, nil)
	assert.False(t, activeByConfidential(t, access, client))

	// Its own refresh token is revoked with the access tokens issued from it
	// (sign-out keeps working).
	access, refresh := publicClientTokens(t, nil)
	revokeAs(t, map[string]any{"token": refresh, "token_type_hint": "refresh_token", "client_id": testMCPClientID}, nil)
	assert.False(t, activeByConfidential(t, access, client))
	resp = post(t, "/oauth2/token", map[string]any{
		"grant_type": "refresh_token", "client_id": testMCPClientID, "refresh_token": refresh,
	}, nil)
	assert.NotEqual(t, http.StatusOK, resp.StatusCode, "a revoked refresh token must not refresh")
	_ = resp.Body.Close()
}

func TestTokenInspectionCaller_PublicClientRevokeLegacy(t *testing.T) {
	useLegacyPublicClientInspection(t)
	foreign, client := foreignToken(t)
	revokeAs(t, map[string]any{"token": foreign, "client_id": testMCPClientID}, nil)
	assert.False(t, activeByConfidential(t, foreign, client), "legacy: possession authorizes revocation")
}

func TestTokenInspectionCaller_ConfidentialRevokeUnchanged(t *testing.T) {
	foreign, client := foreignToken(t)
	_, other := foreignToken(t)
	revokeAs(t, map[string]any{"token": foreign, "client_id": other.ClientID, "client_secret": other.ClientSecret}, nil)
	assert.False(t, activeByConfidential(t, foreign, client), "a confidential client revokes an access token it presents, as before")
}

func TestTokenInspectionCaller_PublicClientRevokeDPoPBound(t *testing.T) {
	_, client := foreignToken(t)
	key, other := generateKey(t), generateKey(t)
	proof := func(k *ecdsa.PrivateKey) map[string]string {
		return revokeProof(t, testServer.URL, k)
	}

	for _, kind := range []string{"access_token", "refresh_token"} {
		t.Run(kind, func(t *testing.T) {
			access, refresh := publicClientTokens(t, key)
			tok := access
			if kind == "refresh_token" {
				tok = refresh
			}
			body := map[string]any{"token": tok, "token_type_hint": kind, "client_id": testMCPClientID}

			revokeRefusedForProof(t, body, nil, "no proof")
			assert.True(t, activeByConfidential(t, access, client), "no proof: nothing revoked")

			revokeRefusedForProof(t, body, proof(other), "a proof for another key")
			assert.True(t, activeByConfidential(t, access, client), "a proof for another key: nothing revoked")

			revokeAs(t, body, proof(key))
			assert.False(t, activeByConfidential(t, access, client), "a proof for the bound key revokes")
		})
	}

	// A malformed proof is refused outright.
	access, _ := publicClientTokens(t, key)
	revokeRefusedForProof(t, map[string]any{"token": access, "client_id": testMCPClientID},
		map[string]string{"DPoP": "not-a-proof"}, "a malformed proof")
	assert.True(t, activeByConfidential(t, access, client))

	// Legacy: no proof asked for, and the header is not read.
	useLegacyPublicClientInspection(t)
	revokeAs(t, map[string]any{"token": access, "client_id": testMCPClientID}, map[string]string{"DPoP": "not-a-proof"})
	assert.False(t, activeByConfidential(t, access, client))
}

// The proof is read only when the token to revoke needs one: a bad DPoP header
// does not stop an unbound token's revocation, say whether another client's
// token is bound, hide a client authentication failure, or fail a revocation
// that has nothing left to do.
func TestTokenInspectionCaller_PublicClientProofReadOnlyWhenNeeded(t *testing.T) {
	foreign, client := foreignToken(t)
	badProof := map[string]string{"DPoP": "not-a-proof"}

	access, _ := publicClientTokens(t, nil)
	revokeAs(t, map[string]any{"token": access, "client_id": testMCPClientID}, badProof)
	assert.False(t, activeByConfidential(t, access, client), "an unbound access token needs no proof")

	access, refresh := publicClientTokens(t, nil)
	revokeAs(t, map[string]any{"token": refresh, "token_type_hint": "refresh_token", "client_id": testMCPClientID}, badProof)
	assert.False(t, activeByConfidential(t, access, client), "an unbound refresh token needs no proof")

	revokeAs(t, map[string]any{"token": foreign, "client_id": testMCPClientID}, badProof)
	assert.True(t, activeByConfidential(t, foreign, client))

	resp := post(t, "/oauth2/token/revoke", map[string]any{"token": foreign, "client_id": "no-such-client"}, badProof)
	require.Equal(t, http.StatusUnauthorized, resp.StatusCode)
	assert.Equal(t, "invalid_client", decode(t, resp)["error"])

	key := generateKey(t)
	bound, _ := publicClientTokens(t, key)
	body := map[string]any{"token": bound, "client_id": testMCPClientID}
	revokeAs(t, body, revokeProof(t, testServer.URL, key))
	require.False(t, activeByConfidential(t, bound, client))
	revokeAs(t, body, nil) // already revoked: RFC 7009 §2.2
}

// A bound refresh token needs a proof for as long as its family has anything
// left to revoke, and none after that (RFC 7009 §2.2).
func TestTokenInspectionCaller_PublicClientRevokesDeadBoundRefreshToken(t *testing.T) {
	_, client := foreignToken(t)
	key := generateKey(t)
	refreshBody := func(tok string) map[string]any {
		return map[string]any{"token": tok, "token_type_hint": "refresh_token", "client_id": testMCPClientID}
	}
	expire := func(tok string) {
		sum := sha256.Sum256([]byte(tok))
		res, err := testDB.ExecContext(context.Background(),
			"UPDATE refresh_tokens SET expires_at = NOW() - interval '1 minute' WHERE token_hash = ?", hex.EncodeToString(sum[:]))
		require.NoError(t, err)
		n, err := res.RowsAffected()
		require.NoError(t, err)
		require.EqualValues(t, 1, n)
	}

	// Rotated out, but its successor is live.
	_, rotated := publicClientTokens(t, key)
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": "refresh_token", "client_id": testMCPClientID, "refresh_token": rotated,
	}, map[string]string{"DPoP": buildDPoPProof(t, key, http.MethodPost, testServer.URL+"/oauth2/token", uuid.NewString())})
	require.Equal(t, http.StatusOK, resp.StatusCode)
	successor := decode(t, resp)["access_token"].(string)
	revokeRefusedForProof(t, refreshBody(rotated), nil, "a rotated-out token of a live family")
	assert.True(t, activeByConfidential(t, successor, client))

	// Revoked with its proof: a retry, with none or the spent one, is a 200.
	proof := revokeProof(t, testServer.URL, key)
	revokeAs(t, refreshBody(rotated), proof)
	assert.False(t, activeByConfidential(t, successor, client))
	revokeAs(t, refreshBody(rotated), nil)
	revokeAs(t, refreshBody(rotated), proof)

	// Expired: the access token issued with it still needs the proof, and once
	// that is gone nothing does.
	access, expired := publicClientTokens(t, key)
	expire(expired)
	revokeRefusedForProof(t, refreshBody(expired), nil, "an expired refresh token with a live access token")
	revokeAs(t, map[string]any{"token": access, "client_id": testMCPClientID}, revokeProof(t, testServer.URL, key))
	revokeAs(t, refreshBody(expired), nil)
}

// A sign-out with the right proof ends the session even when a refresh is in
// flight and the presented token expires before it commits: nothing committed
// is live then, but the refresh is about to add a new token to the family.
func TestTokenInspectionCaller_PublicClientRevocationWaitsForRefresh(t *testing.T) {
	ctx := context.Background()
	key := generateKey(t)
	access, refresh := publicClientTokens(t, key)
	revokeAs(t, map[string]any{"token": access, "client_id": testMCPClientID}, revokeProof(t, testServer.URL, key))
	sum := sha256.Sum256([]byte(refresh))
	var row domain.RefreshToken
	require.NoError(t, testDB.NewSelect().Model(&row).Where("token_hash = ?", hex.EncodeToString(sum[:])).Scan(ctx))
	_, err := testDB.NewUpdate().Model(&row).Set("expires_at = NOW() - interval '1 second'").WherePK().Exec(ctx)
	require.NoError(t, err)

	// The refresh: claimed before the expiry, not committed yet.
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()
	_, err = tx.NewUpdate().Model(&row).Set("state = ?", domain.RefreshTokenStateRevoked).Set("revoked_at = NOW()").WherePK().Exec(ctx)
	require.NoError(t, err)
	successor := row
	successor.ID, successor.TokenHash, successor.ExpiresAt = uuid.NewString(), uid("successor"), time.Now().Add(time.Hour)
	_, err = tx.NewInsert().Model(&successor).Exec(ctx)
	require.NoError(t, err)

	proof := revokeProof(t, testServer.URL, key)
	done := make(chan struct{})
	go func() {
		defer close(done)
		revokeAs(t, map[string]any{"token": refresh, "token_type_hint": "refresh_token", "client_id": testMCPClientID}, proof)
	}()
	select { // it must wait for the refresh; without that it has answered by now
	case <-done:
	case <-time.After(300 * time.Millisecond):
	}
	require.NoError(t, tx.Commit())
	<-done
	var state string
	require.NoError(t, testDB.NewSelect().Model((*domain.RefreshToken)(nil)).Column("state").Where("id = ?", successor.ID).Scan(ctx, &state))
	assert.EqualValues(t, domain.RefreshTokenStateRevoked, state, "the session survived a successful sign-out")
}

// A token that records no client (the api_key grant's) belongs to no other
// client, so holding it is enough to revoke it, also where anonymous callers
// are refused.
func TestTokenInspectionCaller_PublicClientRevokesTokenWithNoClient(t *testing.T) {
	_, client := foreignToken(t)
	testZeroIDServer.SetRequireTokenInspectionAuth(true)
	t.Cleanup(func() { testZeroIDServer.SetRequireTokenInspectionAuth(false) })

	token := issueAPIKeyToken(t, uid("revoke-no-client"))
	require.NotContains(t, decodeJWTPayload(t, token), "client_id")
	revokeAs(t, map[string]any{"token": token, "client_id": testMCPClientID}, nil)
	assert.False(t, activeByConfidential(t, token, client))
}
