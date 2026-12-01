package integration_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"net/http"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
)

// The aggregate graph shows the person a chain acts for. A person has no
// identity row, so /delegations/graph carries them as a principal plus one
// node, shared by every chain acting for them — unlike /delegations/by-jti,
// which sees one lineage at a time.
//
// The topology these tests pin was read off a real three-level chain, not
// assumed. For `person → agent → sub-agent` the raw edges are:
//
//	root grant   jti=R  parent=-  from=""     to=""        ← person holds no identity
//	agent        jti=A  parent=R  from=""     to=agent     ← parent holds no identity either
//	sub-agent    jti=S  parent=A  from=agent  to=sub
//
// So two ends dangle around a person, not one: repointing only the empty `to`
// would leave the agent hanging off nothing and the person with nothing
// beneath them. The graph joins both.

// ── helpers ──────────────────────────────────────────────────────────────────

// gpTenant names its account and project explicitly, so two tenants can share
// an account and differ only by project — which is what the project half of
// the isolation test needs. newTenant always picks "hrd-proj".
func gpTenant(t *testing.T, account, project string) hrdTenant {
	t.Helper()
	tn := hrdTenant{account: account, project: project}
	tn.headers = map[string]string{"X-Account-ID": account, "X-Project-ID": project}
	resp := doRequest(t, http.MethodPut, adminPath("/tenant-settings"),
		map[string]any{"token_profile": "rfc8693"}, tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode, "set token_profile for %s/%s", account, project)
	_ = resp.Body.Close()
	return tn
}

// gpPersonRoot mints a root grant for a NAMED person through the
// trusted-broker principal exchange. Naming the person is the point: two
// calls with the same userID are two chains rooted in one person, which is
// what the shared-node behavior is about. Returns the token and its JTI.
func gpPersonRoot(t *testing.T, tn hrdTenant, userID string, scopes []string) (string, string) {
	t.Helper()
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type": testUserSessionGrant,
		"account_id": tn.account,
		"project_id": tn.project,
		"user_id":    userID,
		"scope":      scopesToString(scopes),
	}, map[string]string{testTrustedServiceHeader: "trusted-service"})
	require.Equal(t, http.StatusOK, resp.StatusCode, "person root for %s", userID)
	tok := decode(t, resp)["access_token"].(string)
	return tok, decodeJWTPayload(t, tok)["jti"].(string)
}

// gpActor is an identity registered once and kept, so the same agent can be
// the actor of several exchanges. hrdTenant.exchange registers a fresh
// identity per call, which cannot express "one agent, two chains".
type gpActor struct {
	id    string
	wimse string
	key   *ecdsa.PrivateKey
}

func gpRegisterActor(t *testing.T, tn hrdTenant, policyID, extID string, scopes []string) gpActor {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	resp := post(t, adminPath("/identities"), map[string]any{
		"external_id":          extID,
		"trust_level":          "unverified",
		"owner_user_id":        "user-test-owner",
		"allowed_scopes":       scopes,
		"credential_policy_id": policyID,
		"public_key_pem":       ecPublicKeyPEM(t, key),
	}, tn.headers)
	require.Equal(t, http.StatusCreated, resp.StatusCode, "register %s", extID)
	got := decode(t, resp)
	return gpActor{id: got["id"].(string), wimse: got["wimse_uri"].(string), key: key}
}

// exchangeFrom exchanges parent for a token bound to this actor. Returns the
// token and its JTI.
func (a gpActor) exchangeFrom(t *testing.T, scopes []string, parent string) (string, string) {
	t.Helper()
	resp := post(t, "/oauth2/token", map[string]any{
		"grant_type":    "urn:ietf:params:oauth:grant-type:token-exchange",
		"subject_token": parent,
		"actor_token":   buildAssertion(t, a.key, a.wimse),
		"scope":         scopesToString(scopes),
	}, nil)
	require.Equal(t, http.StatusOK, resp.StatusCode, "exchange to %s", a.wimse)
	tok := decode(t, resp)["access_token"].(string)
	return tok, decodeJWTPayload(t, tok)["jti"].(string)
}

// gpGraph fetches /delegations/graph for identityID in tn.
func gpGraph(t *testing.T, tn hrdTenant, identityID string) map[string]any {
	t.Helper()
	resp := get(t, adminPath("/delegations/graph?identity_id="+identityID), tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	return decode(t, resp)
}

func gpPrincipals(body map[string]any) []map[string]any {
	raw, _ := body["principals"].([]any)
	out := make([]map[string]any, 0, len(raw))
	for _, p := range raw {
		out = append(out, p.(map[string]any))
	}
	return out
}

func gpNodesByID(body map[string]any) map[string]map[string]any {
	raw, _ := body["nodes"].([]any)
	out := make(map[string]map[string]any, len(raw))
	for _, n := range raw {
		m := n.(map[string]any)
		out[m["id"].(string)] = m
	}
	return out
}

// gpEdgesByJTI indexes edges by JTI — the only key that survives a graph in
// which several edges end at the same identity.
func gpEdgesByJTI(body map[string]any) map[string]map[string]any {
	raw, _ := body["edges"].([]any)
	out := make(map[string]map[string]any, len(raw))
	for _, e := range raw {
		m := e.(map[string]any)
		out[m["jti"].(string)] = m
	}
	return out
}

func gpUserNodeCount(body map[string]any) int {
	n := 0
	for _, node := range gpNodesByID(body) {
		if node["identity_type"] == string(domain.PrincipalUser) {
			n++
		}
	}
	return n
}

// gpForgetPrincipal blanks the principal columns on the named credentials,
// reproducing a row written before migration 048 recorded principals.
func gpForgetPrincipal(t *testing.T, jtis ...string) {
	t.Helper()
	for _, jti := range jtis {
		_, err := testDB.NewUpdate().Model((*domain.IssuedCredential)(nil)).
			Set("principal_type = NULL").
			Set("principal_sub = NULL").
			Set("principal_iss = NULL").
			Where("jti = ?", jti).
			Exec(context.Background())
		require.NoError(t, err, "blank principal on %s", jti)
	}
}

// ── tests ────────────────────────────────────────────────────────────────────

// TestDelegationGraph_OnePersonNodeAcrossChains: one person who authorized two
// chains is one node with both trees beneath it, not the same person repeated
// per chain. That sharing is what the aggregate view is for.
//
//	alice ─┬─ root grant 1 ── agent ── sub-a
//	       └─ root grant 2 ── agent ── sub-b   (the same agent identity)
func TestDelegationGraph_OnePersonNodeAcrossChains(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)
	alice := uid("gp-alice")

	agent := gpRegisterActor(t, tn, policyID, uid("gp-agent"), scopes)
	subA := gpRegisterActor(t, tn, policyID, uid("gp-sub-a"), scopes)
	subB := gpRegisterActor(t, tn, policyID, uid("gp-sub-b"), scopes)

	root1, root1JTI := gpPersonRoot(t, tn, alice, scopes)
	agentTok1, agentJTI1 := agent.exchangeFrom(t, scopes, root1)
	_, subAJTI := subA.exchangeFrom(t, scopes, agentTok1)

	root2, root2JTI := gpPersonRoot(t, tn, alice, scopes)
	agentTok2, agentJTI2 := agent.exchangeFrom(t, scopes, root2)
	_, subBJTI := subB.exchangeFrom(t, scopes, agentTok2)

	body := gpGraph(t, tn, agent.id)

	principals := gpPrincipals(body)
	require.Len(t, principals, 1, "two chains, one person: one principal entry")
	assert.Equal(t, string(domain.PrincipalUser), principals[0]["type"])
	assert.Equal(t, alice, principals[0]["sub"])
	assert.NotEmpty(t, principals[0]["iss"], "a principal is an issuer-and-subject pair")
	person, _ := principals[0]["node_id"].(string)
	require.NotEmpty(t, person, "a person principal names the node that stands for them")

	nodes := gpNodesByID(body)
	assert.Len(t, nodes, 4, "the person, the agent, and both sub-agents")
	require.Contains(t, nodes, person, "the principal's node_id must be a node in the graph")
	assert.Equal(t, string(domain.PrincipalUser), nodes[person]["identity_type"])
	assert.Equal(t, alice, nodes[person]["name"])
	assert.Equal(t, 1, gpUserNodeCount(body), "the person is one node, not one per chain")

	edges := gpEdgesByJTI(body)
	require.Len(t, edges, 6, "both chains are in the graph, three hops each")
	for _, rootJTI := range []string{root1JTI, root2JTI} {
		require.Contains(t, edges, rootJTI)
		assert.Equal(t, person, edges[rootJTI]["to"], "a root grant ends at the person it was issued to")
		assert.Empty(t, edges[rootJTI]["from"], "nothing is above the person")
	}
	for _, agentJTI := range []string{agentJTI1, agentJTI2} {
		require.Contains(t, edges, agentJTI)
		assert.Equal(t, person, edges[agentJTI]["from"],
			"the agent hangs off the person in both chains, not off nothing")
		assert.Equal(t, agent.id, edges[agentJTI]["to"])
	}
	assert.Equal(t, agent.id, edges[subAJTI]["from"], "sub-a hangs off the agent, unchanged")
	assert.Equal(t, subA.id, edges[subAJTI]["to"])
	assert.Equal(t, agent.id, edges[subBJTI]["from"], "sub-b hangs off the agent, unchanged")
	assert.Equal(t, subB.id, edges[subBJTI]["to"])

	for jti, e := range edges {
		to, _ := e["to"].(string)
		assert.Contains(t, nodes, to, "edge %s ends at a node the response carries", jti)
		if from, _ := e["from"].(string); from != "" {
			assert.Contains(t, nodes, from, "edge %s starts at a node the response carries", jti)
		}
	}
}

// TestDelegationGraph_TwoPeopleStayApart: one agent acting for two different
// people is two person nodes, and each chain's edges join their own person.
// An edge is matched to its person by its own JTI, so a shared agent never
// re-parents one person's chain under the other.
func TestDelegationGraph_TwoPeopleStayApart(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)
	alice, bob := uid("gp-alice"), uid("gp-bob")

	agent := gpRegisterActor(t, tn, policyID, uid("gp-shared-agent"), scopes)
	subA := gpRegisterActor(t, tn, policyID, uid("gp-sub-alice"), scopes)
	subB := gpRegisterActor(t, tn, policyID, uid("gp-sub-bob"), scopes)

	aliceRoot, aliceRootJTI := gpPersonRoot(t, tn, alice, scopes)
	aliceAgentTok, aliceAgentJTI := agent.exchangeFrom(t, scopes, aliceRoot)
	_, aliceSubJTI := subA.exchangeFrom(t, scopes, aliceAgentTok)

	bobRoot, bobRootJTI := gpPersonRoot(t, tn, bob, scopes)
	bobAgentTok, bobAgentJTI := agent.exchangeFrom(t, scopes, bobRoot)
	_, bobSubJTI := subB.exchangeFrom(t, scopes, bobAgentTok)

	body := gpGraph(t, tn, agent.id)

	principals := gpPrincipals(body)
	require.Len(t, principals, 2, "two people are two principals")
	nodeFor := map[string]string{}
	for _, p := range principals {
		assert.Equal(t, string(domain.PrincipalUser), p["type"])
		id, _ := p["node_id"].(string)
		require.NotEmpty(t, id)
		nodeFor[p["sub"].(string)] = id
	}
	require.Contains(t, nodeFor, alice)
	require.Contains(t, nodeFor, bob)
	assert.NotEqual(t, nodeFor[alice], nodeFor[bob], "two people, two nodes")

	nodes := gpNodesByID(body)
	assert.Len(t, nodes, 5, "two people, the shared agent, and a sub-agent each")
	assert.Equal(t, 2, gpUserNodeCount(body))

	// Each edge belongs to exactly one person's chain. Checking the mapping by
	// JTI is the point: both chains pass through the same agent identity, so
	// an identity-keyed fix would have no way to tell them apart.
	owner := map[string]string{
		aliceRootJTI: alice, aliceAgentJTI: alice, aliceSubJTI: alice,
		bobRootJTI: bob, bobAgentJTI: bob, bobSubJTI: bob,
	}
	edges := gpEdgesByJTI(body)
	require.Len(t, edges, 6)
	for jti, e := range edges {
		from, _ := e["from"].(string)
		to, _ := e["to"].(string)
		for sub, node := range nodeFor {
			if sub == owner[jti] {
				continue
			}
			assert.NotEqual(t, node, from, "edge %s belongs to %s; it must not start at %s", jti, owner[jti], sub)
			assert.NotEqual(t, node, to, "edge %s belongs to %s; it must not end at %s", jti, owner[jti], sub)
		}
	}

	assert.Equal(t, nodeFor[alice], edges[aliceRootJTI]["to"])
	assert.Equal(t, nodeFor[alice], edges[aliceAgentJTI]["from"])
	assert.Equal(t, nodeFor[bob], edges[bobRootJTI]["to"])
	assert.Equal(t, nodeFor[bob], edges[bobAgentJTI]["from"])
	assert.Equal(t, agent.id, edges[aliceSubJTI]["from"])
	assert.Equal(t, agent.id, edges[bobSubJTI]["from"])
}

// TestDelegationGraph_WorkloadPrincipalGetsNoNode: a chain rooted in a
// workload names its principal but adds no node — the workload already has an
// identity node, and inventing a second one for it would double-count it.
func TestDelegationGraph_WorkloadPrincipalGetsNoNode(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)

	rootTok, rootWIMSE := tn.workloadRoot(t, policyID, scopes)
	rootJTI := decodeJWTPayload(t, rootTok)["jti"].(string)
	agent := gpRegisterActor(t, tn, policyID, uid("gp-wl-agent"), scopes)
	_, agentJTI := agent.exchangeFrom(t, scopes, rootTok)

	body := gpGraph(t, tn, agent.id)

	principals := gpPrincipals(body)
	require.Len(t, principals, 1, "the chain names the workload it acts for")
	assert.Equal(t, string(domain.PrincipalWorkload), principals[0]["type"])
	assert.Equal(t, rootWIMSE, principals[0]["sub"])
	assert.Empty(t, principals[0]["node_id"], "a workload principal gets no node of its own")

	assert.Equal(t, 0, gpUserNodeCount(body), "no person is involved, so no person node")
	nodes := gpNodesByID(body)
	assert.Len(t, nodes, 2, "the root workload and the agent, and nothing added")

	edges := gpEdgesByJTI(body)
	require.Len(t, edges, 2)
	assert.Empty(t, edges[rootJTI]["from"], "a workload root still starts at nothing")
	assert.Equal(t, edges[rootJTI]["to"], edges[agentJTI]["from"],
		"the workload root holds an identity, so the hop below it was never dangling")
}

// TestDelegationGraph_CredentialsPredatingPrincipals: rows written before
// migration 048 carry no principal. The graph still answers — with no
// principal, no person node, and the edges exactly as they were.
func TestDelegationGraph_CredentialsPredatingPrincipals(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)

	agent := gpRegisterActor(t, tn, policyID, uid("gp-legacy-agent"), scopes)
	sub := gpRegisterActor(t, tn, policyID, uid("gp-legacy-sub"), scopes)

	root, rootJTI := gpPersonRoot(t, tn, uid("gp-legacy-alice"), scopes)
	agentTok, agentJTI := agent.exchangeFrom(t, scopes, root)
	_, subJTI := sub.exchangeFrom(t, scopes, agentTok)

	gpForgetPrincipal(t, rootJTI, agentJTI, subJTI)

	body := gpGraph(t, tn, agent.id)

	assert.Empty(t, gpPrincipals(body), "a credential with no recorded principal contributes none")
	assert.Equal(t, 0, gpUserNodeCount(body), "and no person node")
	assert.Len(t, gpNodesByID(body), 2, "only the two identities")

	edges := gpEdgesByJTI(body)
	require.Len(t, edges, 3, "the chain is still walked end to end")
	assert.Empty(t, edges[rootJTI]["to"], "the person's grant stays unattached; there is nobody to attach it to")
	assert.Empty(t, edges[agentJTI]["from"], "and the hop below it stays as it was")
	assert.Equal(t, agent.id, edges[subJTI]["from"], "the rest of the chain is untouched")
}

// TestDelegationGraph_PersonNeverCrossesTenants: a graph shows the person of
// its own account and project and nothing else. Both halves are checked —
// another account, and another project inside the same account.
func TestDelegationGraph_PersonNeverCrossesTenants(t *testing.T) {
	scopes := []string{"data:read"}
	account := uid("gp-acct")

	build := func(tn hrdTenant, person string) (string, string) {
		policyID := tn.policy(t, scopes)
		agent := gpRegisterActor(t, tn, policyID, uid("gp-iso-agent"), scopes)
		root, _ := gpPersonRoot(t, tn, person, scopes)
		_, _ = agent.exchangeFrom(t, scopes, root)
		return agent.id, person
	}

	home := gpTenant(t, account, "gp-proj-home")
	otherProject := gpTenant(t, account, "gp-proj-other")
	otherAccount := gpTenant(t, uid("gp-acct-other"), "gp-proj-home")

	homeAgent, homePerson := build(home, uid("gp-person-home"))
	_, projectPerson := build(otherProject, uid("gp-person-proj"))
	_, accountPerson := build(otherAccount, uid("gp-person-acct"))

	body := gpGraph(t, home, homeAgent)
	principals := gpPrincipals(body)
	require.Len(t, principals, 1, "the home graph names one person")
	assert.Equal(t, homePerson, principals[0]["sub"])
	for _, p := range principals {
		assert.NotEqual(t, projectPerson, p["sub"], "another project's person must not appear")
		assert.NotEqual(t, accountPerson, p["sub"], "another account's person must not appear")
	}
	for id, n := range gpNodesByID(body) {
		assert.NotContains(t, id, projectPerson, "no node may name another project's person")
		assert.NotContains(t, id, accountPerson, "no node may name another account's person")
		assert.NotEqual(t, projectPerson, n["name"])
		assert.NotEqual(t, accountPerson, n["name"])
	}

	// The same identity read from a neighbouring tenant is not visible at all,
	// so neither is its person.
	for _, outsider := range []hrdTenant{otherProject, otherAccount} {
		stranger := gpGraph(t, outsider, homeAgent)
		assert.Empty(t, gpPrincipals(stranger), "no principal leaks to %s/%s", outsider.account, outsider.project)
		assert.Empty(t, stranger["nodes"], "no node leaks to %s/%s", outsider.account, outsider.project)
		assert.Empty(t, stranger["edges"], "no edge leaks to %s/%s", outsider.account, outsider.project)
	}
}

// TestDelegationByJTI_PersonIsAboveTheAgent: the single-chain view had the
// same gap. attachPrincipal repointed only the edges with an empty `to`, so
// the person's root grant found them but the agent exchanged from it kept an
// empty `from` — the person sat above an agent attached to nothing. One hop
// deeper than the existing by-jti coverage, which stops before the gap shows.
func TestDelegationByJTI_PersonIsAboveTheAgent(t *testing.T) {
	tn := newTenant(t, "rfc8693")
	scopes := []string{"data:read"}
	policyID := tn.policy(t, scopes)

	agent := gpRegisterActor(t, tn, policyID, uid("gp-chain-agent"), scopes)
	sub := gpRegisterActor(t, tn, policyID, uid("gp-chain-sub"), scopes)

	alice := uid("gp-chain-alice")
	root, rootJTI := gpPersonRoot(t, tn, alice, scopes)
	agentTok, agentJTI := agent.exchangeFrom(t, scopes, root)
	_, subJTI := sub.exchangeFrom(t, scopes, agentTok)

	resp := get(t, adminPath("/delegations/by-jti/"+subJTI), tn.headers)
	require.Equal(t, http.StatusOK, resp.StatusCode)
	chain := decode(t, resp)

	principal, ok := chain["principal"].(map[string]any)
	require.True(t, ok)
	person := principal["node_id"].(string)
	require.NotEmpty(t, person)

	edges := gpEdgesByJTI(chain)
	require.Len(t, edges, 3)
	assert.Equal(t, person, edges[rootJTI]["to"], "the person's grant ends at the person")
	assert.Equal(t, person, edges[agentJTI]["from"], "and the agent hangs off the person, not off nothing")
	assert.Equal(t, agent.id, edges[agentJTI]["to"])
	assert.Equal(t, agent.id, edges[subJTI]["from"])
	assert.Equal(t, sub.id, edges[subJTI]["to"])

	nodes := gpNodesByID(chain)
	for jti, e := range edges {
		assert.Contains(t, nodes, e["to"], "edge %s ends at a node the chain carries", jti)
		if from, _ := e["from"].(string); from != "" {
			assert.Contains(t, nodes, from, "edge %s starts at a node the chain carries", jti)
		}
	}
}
