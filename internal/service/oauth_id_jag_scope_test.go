package service

import (
	"net/http"
	"slices"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
)

// TestIDJAGScopes pins what an ID-JAG redemption asks for: the ID-JAG's scope
// claim when the request names no scope, exactly the named scopes when the
// claim grants every one, and invalid_scope when it does not. A named scope is
// never dropped silently.
func TestIDJAGScopes(t *testing.T) {
	granted := map[string]any{"scope": "tools:read tools:exec"}

	cases := []struct {
		name      string
		claims    map[string]any
		cfg       domain.ExternalIssuerConfig
		requested string
		want      []string
		wantErr   bool
	}{
		{name: "no scope named: the claim applies", claims: granted, want: []string{"tools:read", "tools:exec"}},
		{name: "blank scope parameter: the claim applies", claims: granted, requested: "   ", want: []string{"tools:read", "tools:exec"}},
		{name: "a subset narrows the token", claims: granted, requested: "tools:read", want: []string{"tools:read"}},
		{name: "the full set, reordered", claims: granted, requested: "tools:exec tools:read", want: []string{"tools:exec", "tools:read"}},
		{name: "a repeated scope is named once", claims: granted, requested: "tools:read tools:read", want: []string{"tools:read"}},
		{name: "a scope the ID-JAG does not grant is refused", claims: granted, requested: "tools:read tools:admin", wantErr: true},
		{name: "no scope claim: any named scope is refused", claims: map[string]any{}, requested: "tools:read", wantErr: true},
		{name: "no scope claim and none named: no scopes", claims: map[string]any{}, want: nil},
		{
			name:      "a mapped claim name (Entra scp), as an array",
			claims:    map[string]any{"scp": []any{"files:read", "files:write"}},
			cfg:       domain.ExternalIssuerConfig{ClaimMapping: map[string]string{"scope": "scp"}},
			requested: "files:read",
			want:      []string{"files:read"},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := idJAGScopes(tc.claims, tc.cfg, tc.requested)
			if tc.wantErr {
				requireOAuthError(t, err, "invalid_scope", http.StatusBadRequest)

				return
			}

			if err != nil {
				t.Fatalf("idJAGScopes: unexpected error %v", err)
			}

			if !slices.Equal(got, tc.want) {
				t.Errorf("idJAGScopes = %v, want %v", got, tc.want)
			}
		})
	}
}
