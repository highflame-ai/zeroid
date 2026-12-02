package service

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// A client_credentials request from a client registered with no scopes is
// refused whatever it names, as today, with the stricter scope rules off or
// in shadow. With token.scope_rules=enforce, one that names no scope goes on
// and is issued a token with no scopes, and one that names a scope stays
// refused. The rest of the grant is covered end to end by the integration
// suite (TestScopeRulesEnforce_ScopelessClient).
func TestRefuseScopelessClient(t *testing.T) {
	const desc = "client is registered with no scopes and cannot be granted any"
	traceIn := func(t *testing.T, mode ScopeRulesMode, requested []string) (context.Context, *scopeTrace) {
		t.Helper()
		svc := &CredentialService{}
		require.NoError(t, svc.SetScopeRulesMode(mode))
		ctx, tr := svc.traceScopes(context.Background(), string(domain.GrantTypeClientCredentials))
		// clientCredentials records the request first, as a request rule A
		// applies to.
		tr.ask(requested, true)
		return ctx, tr
	}
	requireRefusal := func(t *testing.T, err error) {
		t.Helper()
		var oe *OAuthError
		require.ErrorAs(t, err, &oe)
		assert.Equal(t, oautherror.InvalidScope, oe.Code)
		assert.Equal(t, desc, oe.Description)
	}

	t.Run("off: refused whatever it names", func(t *testing.T) {
		for _, requested := range [][]string{nil, {"tools:read"}} {
			_, tr := traceIn(t, ScopeRulesModeOff, requested)
			require.Nil(t, tr, "off mode starts no trace")
			requireRefusal(t, refuseScopelessClient(tr))
		}
	})

	t.Run("shadow: refused whatever it names, and an omitted request records rule A", func(t *testing.T) {
		_, lines := captureScopeRules(t)

		ctx, tr := traceIn(t, ScopeRulesModeShadow, nil)
		err := refuseScopelessClient(tr)
		requireRefusal(t, err)
		tr.done(ctx, err)
		got := lines()
		require.Len(t, got, 1)
		assert.Equal(t, "shadow", got[0]["mode"])
		assert.Equal(t, scopeRuleOmittedRequest, got[0]["rule"])
		assert.Equal(t, "refused", got[0]["today"])
		assert.Equal(t, oautherror.InvalidScope, got[0]["today_code"])
		assert.Equal(t, "issued", got[0]["would"])
		assert.Equal(t, []any{}, got[0]["would_scopes"])

		ctx, tr = traceIn(t, ScopeRulesModeShadow, []string{"tools:read"})
		err = refuseScopelessClient(tr)
		requireRefusal(t, err)
		tr.done(ctx, err)
		assert.Len(t, lines(), 1, "a named scope stays refused under the stricter rules too, so nothing more is recorded")
	})

	t.Run("enforce: an omitted request goes on and is issued no scopes", func(t *testing.T) {
		_, lines := captureScopeRules(t)
		ctx, tr := traceIn(t, ScopeRulesModeEnforce, nil)
		require.NoError(t, refuseScopelessClient(tr))

		// The grant goes on. The omitted request is narrowed to the
		// identity's ceilings as any omitted request is, and IssueCredential's
		// enforcement takes that default away (rule A).
		scopes, err := tr.enforceScopes([]string{"tools:read", "tools:write"})
		require.NoError(t, err)
		assert.Empty(t, scopes)

		tr.done(ctx, nil)
		got := lines()
		require.Len(t, got, 1)
		assert.Equal(t, "enforce", got[0]["mode"])
		assert.Equal(t, scopeRuleOmittedRequest, got[0]["rule"])
		assert.Equal(t, "refused", got[0]["today"], "judged against today's refusal, as shadow judges it")
		assert.Equal(t, "issued", got[0]["would"])
		assert.Equal(t, []any{}, got[0]["would_scopes"])
	})

	t.Run("enforce: a named scope stays refused", func(t *testing.T) {
		_, lines := captureScopeRules(t)
		for _, requested := range [][]string{{"tools:read"}, {"openid"}, {"tools:read", "tools:write"}} {
			ctx, tr := traceIn(t, ScopeRulesModeEnforce, requested)
			err := refuseScopelessClient(tr)
			requireRefusal(t, err)
			requireRefusal(t, tr.answer(err))
			tr.done(ctx, err)
		}
		assert.Empty(t, lines(), "the outcome is today's, so enforce records no change")
	})
}
