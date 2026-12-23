package integration_test

import (
	"crypto/ecdsa"
	"net/http"
	"net/url"
	"testing"

	"github.com/google/uuid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The assertion branch and the CIMD branch under the new public-client rules.
//
//	go test ./tests/integration/ -run 'TestTokenInspectionBranches' -count=1

// A private_key_jwt client is confidential: it introspects, revokes a token it
// presents, and is not asked for a DPoP proof, even when it sends a bad one.
func TestTokenInspectionBranches_PrivateKeyJWTClient(t *testing.T) {
	clientID := uid("inspect-pkjwt")
	key := generateKey(t)
	reg := post(t, adminPath("/oauth/clients"), map[string]any{
		"client_id":                  clientID,
		"name":                       clientID,
		"token_endpoint_auth_method": "private_key_jwt",
		"jwks":                       clientJWKS(t, key),
		"grant_types":                []string{"client_credentials"},
	}, nil)
	require.Equal(t, http.StatusCreated, reg.StatusCode)
	_ = reg.Body.Close()

	asClient := func() map[string]any {
		return map[string]any{
			"client_id":             clientID,
			"client_assertion":      clientAssertionFor(t, key, clientID),
			"client_assertion_type": clientAssertionType,
		}
	}

	foreign, owner := foreignToken(t)
	body := asClient()
	body["token"] = foreign
	resp := post(t, "/oauth2/token/introspect", body, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, true, decode(t, resp)["active"])

	// A DPoP-bound public-client token, revoked with a junk DPoP header.
	bound, _ := publicClientTokens(t, generateKey(t))
	body = asClient()
	body["token"] = bound
	revokeAs(t, body, map[string]string{"DPoP": "not-a-proof"})
	assert.False(t, activeByConfidential(t, bound, owner), "a confidential client revokes without a proof")

	body = asClient()
	body["token"] = foreign
	revokeAs(t, body, nil)
	assert.False(t, activeByConfidential(t, foreign, owner))
}

// A confidential (secret) client sending an invalid DPoP header is not refused.
func TestTokenInspectionBranches_ConfidentialIgnoresDPoPHeader(t *testing.T) {
	foreign, owner := foreignToken(t)
	_, other := foreignToken(t)
	revokeAs(t, map[string]any{"token": foreign, "client_id": other.ClientID, "client_secret": other.ClientSecret},
		map[string]string{"DPoP": "not-a-proof"})
	assert.False(t, activeByConfidential(t, foreign, owner))
}

// A public CIMD client is held to the DPoP rule like a registered one.
func TestTokenInspectionBranches_CIMDPublicDPoPBound(t *testing.T) {
	base, docClient := newCIMDRevokeOrigin(t)
	srvURL := newCIMDZeroID(t, docClient).URL
	introspectAs := cimdRevokeIntrospector(t, srvURL)
	clientID := base + "/" + uid("dpop") + ".json"
	key, other := generateKey(t), generateKey(t)

	verifier, challenge := buildPKCEPair(t)
	code := authorizeAndGetCode(t, srvURL, clientID, challenge)
	status, tok := postFormTo(t, srvURL, "/oauth2/token", url.Values{
		"grant_type":    {"authorization_code"},
		"client_id":     {clientID},
		"code":          {code},
		"code_verifier": {verifier},
		"redirect_uri":  {cimdTestRedirectURI},
	}, map[string]string{"DPoP": buildDPoPProof(t, key, http.MethodPost, srvURL+"/oauth2/token", uuid.NewString())})
	require.Equal(t, http.StatusOK, status, "DPoP-bound CIMD token exchange: %v", tok)
	access, _ := tok["access_token"].(string)
	require.NotEmpty(t, access)

	revoke := func(headers map[string]string, wantStatus int) {
		s, b := postFormTo(t, srvURL, "/oauth2/token/revoke", url.Values{"token": {access}, "client_id": {clientID}}, headers)
		require.Equal(t, wantStatus, s, "%v", b)
	}
	proofBy := func(k *ecdsa.PrivateKey) map[string]string {
		return map[string]string{"DPoP": buildDPoPProof(t, k, http.MethodPost, srvURL+"/oauth2/token/revoke", uuid.NewString())}
	}

	revoke(nil, http.StatusBadRequest)
	assert.Equal(t, true, introspectAs(access)["active"], "no proof: nothing revoked")
	revoke(proofBy(other), http.StatusBadRequest)
	assert.Equal(t, true, introspectAs(access)["active"], "a proof for another key: nothing revoked")
	revoke(proofBy(key), http.StatusOK)
	assert.Equal(t, false, introspectAs(access)["active"], "a proof for the bound key revokes")
}

// An anonymous caller (where the deployment allows one) is unchanged: it
// revokes a DPoP-bound token it presents without a proof, and a stray DPoP
// header is not read.
func TestTokenInspectionBranches_AnonymousUnchanged(t *testing.T) {
	_, owner := foreignToken(t)
	bound, _ := publicClientTokens(t, generateKey(t))
	revokeAs(t, map[string]any{"token": bound}, map[string]string{"DPoP": "not-a-proof"})
	assert.False(t, activeByConfidential(t, bound, owner))
}
