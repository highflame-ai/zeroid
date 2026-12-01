package service

import (
	"fmt"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
)

// principalCred is a credential carrying nothing but what attachPrincipals
// reads: its JTI and the principal its chain acts for.
func principalCred(jti, sub string, typ domain.PrincipalType) *domain.IssuedCredential {
	return &domain.IssuedCredential{
		JTI:           jti,
		PrincipalType: typ,
		PrincipalSub:  sub,
		PrincipalIss:  "https://idp.test",
	}
}

// graphOf returns a graph holding identityNodes placeholder nodes and one
// edge per credential, as buildGraph would have left it.
func graphOf(identityNodes int, creds []*domain.IssuedCredential) *Graph {
	g := &Graph{Nodes: make([]*GraphNode, 0, identityNodes)}
	for i := range identityNodes {
		g.Nodes = append(g.Nodes, &GraphNode{ID: fmt.Sprintf("identity-%d", i)})
	}
	for _, c := range creds {
		g.Edges = append(g.Edges, &GraphEdge{JTI: c.JTI})
	}
	return g
}

// TestAttachPrincipals_PersonNodesCountAgainstMaxGraphNodes pins the decision
// that person nodes come out of the same budget as identity nodes: the cap is
// the size of the response, and a graph of 500 identities acting for 500
// different people would otherwise return 1000 nodes.
//
// This is unreachable from the API without 500 credentials in one tree, which
// is why it is pinned here rather than in tests/integration.
func TestAttachPrincipals_PersonNodesCountAgainstMaxGraphNodes(t *testing.T) {
	creds := []*domain.IssuedCredential{
		principalCred("jti-a", "alice", domain.PrincipalUser),
		principalCred("jti-b", "bob", domain.PrincipalUser),
		principalCred("jti-c", "carol", domain.PrincipalUser),
	}
	g := graphOf(MaxGraphNodes-1, creds)

	attachPrincipals(g, creds)

	if len(g.Nodes) != MaxGraphNodes {
		t.Fatalf("nodes = %d, want %d: person nodes must not push the graph past the cap", len(g.Nodes), MaxGraphNodes)
	}
	if !g.Truncated {
		t.Error("a graph that dropped a person node must report itself truncated")
	}
	if len(g.Principals) != 3 {
		t.Fatalf("principals = %d, want 3: an entry is cheap and is still owed for every person", len(g.Principals))
	}
	if g.Principals[0].Sub != "alice" || g.Principals[0].NodeID == "" {
		t.Errorf("the first person in credential order takes the last free slot, got %+v", g.Principals[0])
	}
	for _, p := range g.Principals[1:] {
		if p.NodeID != "" {
			t.Errorf("%s has no node in the response, so it must name none: got %q", p.Sub, p.NodeID)
		}
	}

	// The invariant the cap must not break: every endpoint an edge names is a
	// node the response carries.
	have := make(map[string]struct{}, len(g.Nodes))
	for _, n := range g.Nodes {
		have[n.ID] = struct{}{}
	}
	for _, e := range g.Edges {
		for _, end := range []string{e.From, e.To} {
			if end == "" {
				continue
			}
			if _, ok := have[end]; !ok {
				t.Errorf("edge %s names %q, which is not a node in the response", e.JTI, end)
			}
		}
	}
}

// TestAttachPrincipals_OrderFollowsTheCredentials: the response order comes
// from the credential slice, never from a map, so two calls on the same graph
// return the same thing.
func TestAttachPrincipals_OrderFollowsTheCredentials(t *testing.T) {
	creds := []*domain.IssuedCredential{
		principalCred("jti-1", "carol", domain.PrincipalUser),
		principalCred("jti-2", "alice", domain.PrincipalUser),
		principalCred("jti-3", "svc", domain.PrincipalWorkload),
		principalCred("jti-4", "carol", domain.PrincipalUser),
		principalCred("jti-5", "", ""),
	}

	want := []string{"carol", "alice", "svc"}
	for attempt := range 5 {
		g := graphOf(2, creds)
		attachPrincipals(g, creds)

		if len(g.Principals) != len(want) {
			t.Fatalf("attempt %d: principals = %d, want %d (carol once, and nothing for the unrecorded credential)",
				attempt, len(g.Principals), len(want))
		}
		for i, sub := range want {
			if g.Principals[i].Sub != sub {
				t.Fatalf("attempt %d: principal %d = %q, want %q", attempt, i, g.Principals[i].Sub, sub)
			}
		}
		if g.Principals[2].NodeID != "" {
			t.Errorf("a workload principal gets no node: got %q", g.Principals[2].NodeID)
		}
		if g.Truncated {
			t.Error("nothing was dropped, so the graph is not truncated")
		}
	}
}

// TestAttachPrincipals_IgnoresCredentialsWithNoEdge: buildGraph truncates the
// credential list, and a principal whose chain is not in the response would
// name a tree the caller cannot see.
func TestAttachPrincipals_IgnoresCredentialsWithNoEdge(t *testing.T) {
	kept := principalCred("jti-kept", "alice", domain.PrincipalUser)
	dropped := principalCred("jti-dropped", "bob", domain.PrincipalUser)

	g := graphOf(1, []*domain.IssuedCredential{kept})
	attachPrincipals(g, []*domain.IssuedCredential{kept, dropped})

	if len(g.Principals) != 1 || g.Principals[0].Sub != "alice" {
		t.Fatalf("principals = %+v, want alice alone", g.Principals)
	}
}
