package agentprovider

import (
	"context"
	"errors"
	"net/http"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

func TestParentDead(t *testing.T) {
	for name, tc := range map[string]struct {
		err  error
		dead bool
	}{
		"a refusal":              {&refusal{code: "denied"}, true},
		"a signature error":      {aauth.SigErr(aauth.ErrCodeRevokedJWT, "revoked"), true},
		"a 4xx OAuth error":      {service.NewOAuthError("invalid_grant", "revoked", http.StatusBadRequest), true},
		"a 5xx OAuth error":      {service.NewOAuthError("server_error", "down", http.StatusInternalServerError), false},
		"a plain read failure":   {errors.New("connection reset"), false},
		"a wrapped read failure": {errors.Join(errors.New("re-checking"), errors.New("timeout")), false},
	} {
		if got := parentDead(tc.err); got != tc.dead {
			t.Errorf("%s: parentDead = %v, want %v", name, got, tc.dead)
		}
	}
}

// TestConfirmParentKeepsOnReadFailure: with keepOnReadFailure (a refresh), a
// parent check that failed to read revokes nothing, and its error is
// returned for a server error. The Provider has no services here, so a
// revoke would panic.
func TestConfirmParentKeepsOnReadFailure(t *testing.T) {
	p := &Provider{}
	readFailure := errors.New("connection reset")
	err := p.confirmParent(context.Background(), &domain.IssuedCredential{JTI: "child"}, "test", true,
		func(context.Context) error { return readFailure })
	if !errors.Is(err, readFailure) {
		t.Fatalf("got %v, want the read failure", err)
	}
	if err := p.confirmParent(context.Background(), &domain.IssuedCredential{JTI: "child"}, "test", true,
		func(context.Context) error { return nil }); err != nil {
		t.Fatalf("a live parent: %v", err)
	}
}
