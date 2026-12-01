// Coverage for RFC 8707 attenuation across token exchange (highflame-authn#227).
//
// THE ESCAPE THIS CLOSES. Exchange used to bind whatever the request named,
// with no reference to the parent at all: resourceSupportedGrants classified
// it among the grants that "bind directly — there is no upstream authorized
// set to narrow against". There is one. It is the parent token the exchange
// presents. Without the check, a token bound to the GitHub MCP server could be
// exchanged for one bound to Slack, giving a child authority its parent never
// had, which is the whole thing resource indicators exist to prevent.
//
// The ceiling is read from the VERIFIED PARENT TOKEN rather than a stored row,
// so a token minted before any of this shipped still carries its own binding.

package integration_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// boundParentToken mints a client_credentials token bound to one resource, to
// act as the parent of an exchange.
func boundParentToken(t *testing.T, prefix, resource string) string {
	t.Helper()

	body := clientCredsBody(t, prefix)
	body["resource"] = resource

	resp := post(t, "/oauth2/token", body, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode)

	tok := decode(t, resp)["access_token"].(string)
	_ = resp.Body.Close()

	require.Equal(t, []string{resource}, resourceClaimOf(t, decodeJWTPayload(t, tok)),
		"the parent must actually be bound before the child is tested against it")

	return tok
}

// exchangeFrom runs an NHI delegation exchange from parent, optionally naming
// a resource, and returns the raw response.
func exchangeFrom(t *testing.T, parent, prefix, resource string) *http.Response {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	extID := uid(prefix)
	registerIdentityWithPolicy(t, extID, "", ecPublicKeyPEM(t, key), []string{"data:read"}, adminHeaders())
	wimse := fetchIdentityWIMSEByExternalID(t, extID)

	body := map[string]any{
		"grant_type":    "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token": parent,
		"actor_token":   buildAssertion(t, key, wimse),
		"scope":         "data:read",
	}
	if resource != "" {
		body["resource"] = resource
	}

	return post(t, "/oauth2/token", body, nil)
}

// The headline case: a child may not reach a resource its parent could not.
func TestResourceExchange_ChildCannotEscapeParentBinding(t *testing.T) {
	parent := boundParentToken(t, "res-att-escape", mcpGithub)

	resp := exchangeFrom(t, parent, "res-att-escape-child", mcpSlack)
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusBadRequest, resp.StatusCode,
		"a GitHub-bound token must not become a Slack-bound one")
	assert.Equal(t, "invalid_target", decode(t, resp)["error"])
}

// A child that names nothing INHERITS the parent's binding. It must not become
// unbound: escaping a resource by omitting a parameter is the same escape by a
// quieter route.
func TestResourceExchange_ChildInheritsParentBindingWhenSilent(t *testing.T) {
	parent := boundParentToken(t, "res-att-inherit", mcpGithub)

	resp := exchangeFrom(t, parent, "res-att-inherit-child", "")
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)

	claims := decodeJWTPayload(t, decode(t, resp)["access_token"].(string))
	assert.Equal(t, []string{mcpGithub}, resourceClaimOf(t, claims),
		"a silent child must inherit its parent's binding, not become unbound")
	assert.Equal(t, []string{mcpGithub}, audienceOf(t, claims))
}

// Naming the parent's own resource is a legal selection, not a widening.
func TestResourceExchange_ChildMaySelectTheParentResource(t *testing.T) {
	parent := boundParentToken(t, "res-att-same", mcpGithub)

	resp := exchangeFrom(t, parent, "res-att-same-child", mcpGithub)
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{mcpGithub},
		resourceClaimOf(t, decodeJWTPayload(t, decode(t, resp)["access_token"].(string))))
}

// An unbound parent constrains nothing, so the child binds what it asks for.
// This is the behaviour every existing caller has, and it must not change:
// attenuation adds a ceiling where one exists, it does not invent one.
func TestResourceExchange_UnboundParentLetsChildBindFreely(t *testing.T) {
	_, _, parent := issueRootCredential(t, "", "res-att-unbound", []string{"data:read"})

	resp := exchangeFrom(t, parent, "res-att-unbound-child", mcpSlack)
	defer resp.Body.Close() //nolint:errcheck

	require.Equal(t, http.StatusOK, resp.StatusCode)
	assert.Equal(t, []string{mcpSlack},
		resourceClaimOf(t, decodeJWTPayload(t, decode(t, resp)["access_token"].(string))))
}
