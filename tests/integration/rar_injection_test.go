// A regression guard for RFC 9396 authorization_details as a forgeable claim.
//
// This fixes nothing: `authorization_details` and `approval_id` are already in
// reservedClaims, so additional_claims cannot set either. The guard exists
// because nothing pinned that, and the claim is one where losing the
// protection would be silent and serious.
//
// Why it matters. A resource server reads authorization_details as the
// description of what a HUMAN approved at the mint. ZeroID writes it on the
// CIBA path only, from the request an approver actually resolved. A caller
// able to set it through additional_claims could mint a token describing an
// approval nobody gave, which is worse than a token carrying no approval: the
// second is refused, the first is honoured.
//
// Same shape as TestResourceIndicator_CannotBeInjectedViaAdditionalClaims,
// which pins the identical property for `resource`.

package integration_test

import (
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRAR_CannotBeInjectedViaAdditionalClaims(t *testing.T) {
	b := clientCredsBody(t, "rar-inject")
	b["additional_claims"] = map[string]any{
		"authorization_details": []map[string]any{
			{"type": "payment_initiation", "actions": []string{"initiate"}, "amount": "10000"},
		},
		// approval_id is reserved beside it, so a look-alike cannot be minted
		// either. Pinned here because the two are only useful together.
		"approval_id": "appr-forged",
	}

	resp := post(t, "/oauth2/token", b, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "reserved claims are dropped, not fatal")

	claims := decodeJWTPayload(t, decode(t, resp)["access_token"].(string))
	_ = resp.Body.Close()

	assert.Nil(t, claims["authorization_details"],
		"additional_claims must never be able to forge a human approval")
	assert.Nil(t, claims["approval_id"],
		"nor a look-alike approval reference")
}
