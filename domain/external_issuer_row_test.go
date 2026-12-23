package domain

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func validRow() *ExternalIssuer {
	e := &ExternalIssuer{
		AccountID:    "acct-1",
		Issuer:       "https://acme.okta.com",
		Kind:         IssuerKindPerson,
		JWKSURI:      "https://acme.okta.com/oauth2/v1/keys",
		Audiences:    []string{"https://zeroid.example.com"},
		ClaimMapping: map[string]string{"user_id": "sub"},
	}
	e.Normalize()
	return e
}

func issuerCode(err error) string {
	var ve *IssuerValidationError
	if errors.As(err, &ve) {
		return ve.Code
	}
	return ""
}

func TestExternalIssuerValidate(t *testing.T) {
	cases := []struct {
		name   string
		mutate func(*ExternalIssuer)
		v      IssuerValidation
		want   string
	}{
		{name: "valid", mutate: func(*ExternalIssuer) {}},
		{name: "ES384 (AWS STS)", mutate: func(e *ExternalIssuer) { e.Algorithms = []string{"RS256", "ES384"} }},
		{name: "ES512 unsupported", mutate: func(e *ExternalIssuer) { e.Algorithms = []string{"ES512"} }, want: "invalid_algorithms"},
		{name: "bad kind", mutate: func(e *ExternalIssuer) { e.Kind = "robot" }, want: "invalid_kind"},
		{name: "aauth agent provider", mutate: agentProviderRow},
		{name: "aauth agent provider adopts only with an owner too", mutate: func(e *ExternalIssuer) {
			agentProviderRow(e)
			e.FirstContact, e.FirstContactProjectID = FirstContactAdopt, "proj"
		}, want: "first_contact_mapping_required"},
		{name: "a workload row adopts only with an owner", mutate: func(e *ExternalIssuer) {
			e.Kind, e.Audiences, e.ClaimMapping = IssuerKindWorkload, []string{"https://zeroid.example"}, map[string]string{}
			e.FirstContact, e.FirstContactProjectID = FirstContactAdopt, "proj"
		}, want: "first_contact_mapping_required"},
		{name: "aauth agent provider with PS256", mutate: func(e *ExternalIssuer) {
			agentProviderRow(e)
			e.Algorithms = []string{"PS256"}
		}, want: "invalid_algorithms"},
		{name: "aauth agent provider with audiences", mutate: func(e *ExternalIssuer) {
			agentProviderRow(e)
			e.Audiences = []string{"https://zeroid.example"}
		}, want: "invalid_audiences"},
		{name: "aauth agent provider with a claim mapping", mutate: func(e *ExternalIssuer) {
			agentProviderRow(e)
			e.ClaimMapping = map[string]string{"name": "name"}
		}, want: "invalid_claim_mapping"},
		{name: "Ed25519 on a person row", mutate: func(e *ExternalIssuer) { e.Algorithms = []string{"Ed25519"} }, want: "invalid_algorithms"},
		{name: "http issuer", mutate: func(e *ExternalIssuer) { e.Issuer = "http://acme.okta.com" }, want: "invalid_issuer"},
		{name: "http issuer allowed with private endpoints", mutate: func(e *ExternalIssuer) {
			e.Issuer = "http://mockidp:8080/okta"
			e.JWKSURI = "http://mockidp:8080/okta/oauth2/v1/keys"
		}, v: IssuerValidation{AllowHTTP: true}},
		{name: "issuer with query", mutate: func(e *ExternalIssuer) { e.Issuer = "https://acme.okta.com?x=1" }, want: "invalid_issuer"},
		{name: "templated issuer", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://login.microsoftonline.com/{tenantid}/v2.0"
		}, want: "invalid_issuer"},
		{name: "entra common as person", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://login.microsoftonline.com/common/v2.0"
		}, want: "invalid_issuer"},
		{name: "entra organizations as person", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://login.microsoftonline.com/organizations/v2.0"
		}, want: "invalid_issuer"},
		{name: "entra consumers as person", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://login.microsoftonline.com/consumers/v2.0"
		}, want: "invalid_issuer"},
		{name: "entra common as workload is refused too", mutate: func(e *ExternalIssuer) {
			e.Kind = IssuerKindWorkload
			e.Issuer = "https://login.microsoftonline.com/common/v2.0"
			e.ClaimConstraints = map[string][]string{"tid": {"t"}}
		}, want: "invalid_issuer"},
		{name: "GitHub Actions as a person issuer", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://token.actions.githubusercontent.com/"
		}, v: IssuerValidation{PinClaim: "repository_owner_id"}, want: "invalid_issuer"},
		{name: "GitHub Actions as a workload issuer", mutate: func(e *ExternalIssuer) {
			e.Kind = IssuerKindWorkload
			e.Issuer = "https://token.actions.githubusercontent.com"
			e.ClaimConstraints = map[string][]string{"repository_owner_id": {"123"}}
		}, v: IssuerValidation{PinClaim: "repository_owner_id"}},
		{name: "personal Microsoft accounts are unclaimable", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://login.microsoftonline.com/9188040d-6c67-4c5b-b112-36a304b66dad/v2.0"
		}, want: "invalid_issuer"},
		{name: "http jwks_uri", mutate: func(e *ExternalIssuer) { e.JWKSURI = "http://acme.okta.com/keys" }, want: "invalid_jwks_uri"},
		{name: "person row without audiences (bindings admit client ids)", mutate: func(e *ExternalIssuer) { e.Audiences = nil }},
		{name: "workload row without audiences", mutate: func(e *ExternalIssuer) {
			e.Kind = IssuerKindWorkload
			e.Audiences = nil
		}, want: "invalid_audiences"},
		{name: "HS256", mutate: func(e *ExternalIssuer) { e.Algorithms = []string{"HS256"} }, want: "invalid_algorithms"},
		{name: "none alg", mutate: func(e *ExternalIssuer) { e.Algorithms = []string{"none"} }, want: "invalid_algorithms"},
		{name: "propagate groups", mutate: func(e *ExternalIssuer) { e.PropagateClaims = []string{"groups"} }, want: "invalid_propagate_claims"},
		{name: "unknown mapping key", mutate: func(e *ExternalIssuer) { e.ClaimMapping["sub"] = "sub" }, want: "invalid_claim_mapping"},
		{name: "groups mapping", mutate: func(e *ExternalIssuer) { e.ClaimMapping["groups"] = "groups" }},
		{name: "groups mapping to a renamed claim", mutate: func(e *ExternalIssuer) { e.ClaimMapping["groups"] = "member_of" }},
		{name: "groups mapping names no claim", mutate: func(e *ExternalIssuer) { e.ClaimMapping["groups"] = " " }, want: "invalid_claim_mapping"},
		{name: "groups mapping with surrounding whitespace", mutate: func(e *ExternalIssuer) { e.ClaimMapping["groups"] = " groups" }, want: "invalid_claim_mapping"},
		{name: "groups mapping with trailing whitespace", mutate: func(e *ExternalIssuer) { e.ClaimMapping["groups"] = "groups\t" }, want: "invalid_claim_mapping"},
		{name: "groups mapping on a workload row", mutate: func(e *ExternalIssuer) {
			e.Kind = IssuerKindWorkload
			e.ClaimMapping["groups"] = "groups"
		}, want: "invalid_claim_mapping"},
		{name: "groups mapping too long", mutate: func(e *ExternalIssuer) {
			e.ClaimMapping["groups"] = strings.Repeat("g", maxClaimNameBytes+1)
		}, want: "invalid_claim_mapping"},
		// An IdP claim never sets a token's role or capabilities.
		{name: "role is a reserved mapping key", mutate: func(e *ExternalIssuer) { e.ClaimMapping["role"] = "groups" }, want: "claim_mapping_reserved"},
		{name: "privilege_scope is a reserved mapping key", mutate: func(e *ExternalIssuer) { e.ClaimMapping["privilege_scope"] = "scp" }, want: "claim_mapping_reserved"},
		{name: "reserved on a workload row too", mutate: func(e *ExternalIssuer) {
			e.Kind = IssuerKindWorkload
			e.ClaimMapping = map[string]string{"role": "roles"}
		}, want: "claim_mapping_reserved"},
		{name: "role mapped to an over-long claim is still reserved", mutate: func(e *ExternalIssuer) {
			e.ClaimMapping["role"] = strings.Repeat("r", maxClaimNameBytes+1)
		}, want: "claim_mapping_reserved"},
		{name: "role mapped to a claim over 255 bytes is still reserved", mutate: func(e *ExternalIssuer) {
			e.ClaimMapping["role"] = strings.Repeat("r", 256)
		}, want: "claim_mapping_reserved"},
		{name: "a claim named role may feed another key", mutate: func(e *ExternalIssuer) { e.ClaimMapping["name"] = "role" }},
		{name: "person without user key", mutate: func(e *ExternalIssuer) { e.ClaimMapping = map[string]string{} }, want: "invalid_claim_mapping"},
		{name: "workload without user key", mutate: func(e *ExternalIssuer) {
			e.Kind = IssuerKindWorkload
			e.ClaimMapping = map[string]string{}
		}},
		{name: "constraint on aud pins nothing", mutate: func(e *ExternalIssuer) {
			e.ClaimConstraints = map[string][]string{"aud": {"x"}}
		}, want: "invalid_claim_constraints"},
		{name: "constraint on iss pins nothing", mutate: func(e *ExternalIssuer) {
			e.ClaimConstraints = map[string][]string{"iss": {"https://acme.okta.com"}}
		}, want: "invalid_claim_constraints"},
		{name: "empty constraint", mutate: func(e *ExternalIssuer) {
			e.ClaimConstraints = map[string][]string{"hd": {}}
		}, want: "invalid_claim_constraints"},
		{name: "shared without constraints", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://accounts.google.com"
		}, v: IssuerValidation{PinClaim: "hd"}, want: "shared_issuer_requires_constraints"},
		{name: "shared with constraints but not on its pinning claim", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://accounts.google.com"
			e.ClaimConstraints = map[string][]string{"email_verified": {"true"}}
		}, v: IssuerValidation{PinClaim: "hd"}, want: "shared_issuer_requires_constraints"},
		{name: "shared with constraints", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://accounts.google.com"
			e.ClaimConstraints = map[string][]string{"hd": {"acme.com"}}
		}, v: IssuerValidation{PinClaim: "hd"}},
		{name: "issuer too long", mutate: func(e *ExternalIssuer) {
			e.Issuer = "https://acme.okta.com/" + strings.Repeat("a", MaxIssuerURLBytes)
		}, want: "invalid_issuer"},
		{name: "constraint value too long", mutate: func(e *ExternalIssuer) {
			e.ClaimConstraints = map[string][]string{"hd": {strings.Repeat("a", 300)}}
		}, want: "invalid_claim_constraints"},
		{name: "too many audiences", mutate: func(e *ExternalIssuer) {
			for i := 0; i < 51; i++ {
				e.Audiences = append(e.Audiences, fmt.Sprintf("a%d", i))
			}
		}, want: "invalid_audiences"},
		{name: "token age too long", mutate: func(e *ExternalIssuer) { e.MaxTokenAgeSeconds = 7200 }, want: "invalid_max_token_age"},
		{name: "jwks ttl too short", mutate: func(e *ExternalIssuer) { e.JWKSCacheTTLSeconds = 5 }, want: "invalid_jwks_cache_ttl"},
		{name: "connector without ref", mutate: func(e *ExternalIssuer) { e.Source = IssuerSourceConnector }, want: "invalid_source"},
		{name: "admin with ref", mutate: func(e *ExternalIssuer) { e.SourceRef = "conn-1" }, want: "invalid_source"},
		{name: "config source is not writable", mutate: func(e *ExternalIssuer) { e.Source = IssuerSourceConfig }, want: "invalid_source"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validRow()
			tc.mutate(e)
			err := e.Validate(tc.v)
			if got := issuerCode(err); got != tc.want {
				t.Fatalf("code = %q (err %v), want %q", got, err, tc.want)
			}
		})
	}
}

func TestExternalIssuerUniquenessKey(t *testing.T) {
	a := validRow()
	a.ClaimConstraints = map[string][]string{"hd": {"acme", "beta"}, "groups": {"x"}}
	b := validRow()
	b.ClaimConstraints = map[string][]string{"hd": {"beta", "acme"}, "groups": {"y"}}
	if a.UniquenessKey("") != "" {
		t.Fatal("a customer-unique issuer has an empty key, so one row per kind")
	}
	if a.UniquenessKey("hd") == "" || a.UniquenessKey("hd") != b.UniquenessKey("hd") {
		t.Fatal("the key is the pinning claim's values, in any order; other constraints do not count")
	}
	b.ClaimConstraints["hd"] = []string{"acme"}
	if a.UniquenessKey("hd") == b.UniquenessKey("hd") {
		t.Fatal("different pins give different keys")
	}
}

func TestExternalIssuerConstraintsMatch(t *testing.T) {
	e := validRow()
	e.ClaimConstraints = map[string][]string{"tid": {"t1"}, "groups": {"agents"}}
	if !e.ConstraintsMatch(map[string]any{"tid": "t1", "groups": []any{"x", "agents"}}, "") {
		t.Fatal("matching claims must match")
	}
	if e.ConstraintsMatch(map[string]any{"tid": "t2", "groups": []any{"agents"}}, "") {
		t.Fatal("a wrong value must not match")
	}
	if e.ConstraintsMatch(map[string]any{"groups": []any{"agents"}}, "") {
		t.Fatal("a missing claim must not match")
	}
	if e.ConstraintsMatch(map[string]any{"tid": 1, "groups": "agents"}, "") {
		t.Fatal("a non-string claim must not match")
	}
	if !e.ConstraintsMatch(map[string]any{"tid": "t1", "groups": []any{"agents"}}, "tid") {
		t.Fatal("a scalar pin matches")
	}
	if e.ConstraintsMatch(map[string]any{"tid": []any{"t1", "t2"}, "groups": []any{"agents"}}, "tid") {
		t.Fatal("an array in the pinning claim must not match: it could name several customers")
	}
}

func TestValidateSharedIssuers(t *testing.T) {
	if err := ValidateSharedIssuers(DefaultSharedIssuers, false); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][]SharedIssuer{
		{{Issuer: "https://x"}},
		{{Issuer: "https://x", PinClaim: "aud"}},
		{{Issuer: "http://x", PinClaim: "hd"}},
	} {
		if ValidateSharedIssuers(bad, false) == nil {
			t.Fatalf("%v must be refused", bad)
		}
	}
	local := []SharedIssuer{{Issuer: "http://mockidp:8080/google", PinClaim: "hd"}}
	if err := ValidateSharedIssuers(local, true); err != nil {
		t.Fatalf("with private endpoints allowed an http shared issuer is accepted: %v", err)
	}
	if ValidateSharedIssuers([]SharedIssuer{{Issuer: "http://x"}}, true) == nil {
		t.Fatal("allowHTTP never waives the pinning claim")
	}
}

func TestApplyIssuerPreset(t *testing.T) {
	const tid = "11111111-2222-3333-4444-555555555555"
	t.Run("entra fills keys, oid and the tid pin", func(t *testing.T) {
		e := &ExternalIssuer{Kind: IssuerKindPerson, Issuer: "https://login.microsoftonline.com/" + tid + "/v2.0", Audiences: []string{"app"}}
		if err := ApplyIssuerPreset(e, IssuerPresetEntra); err != nil {
			t.Fatal(err)
		}
		if e.JWKSURI != "" {
			t.Fatalf("jwks_uri = %s; it comes from discovery, never a preset", e.JWKSURI)
		}
		if e.ClaimMapping["user_id"] != "oid" || e.ClaimMapping["email_verified"] != "xms_edov" {
			t.Fatalf("mapping = %v", e.ClaimMapping)
		}
		if got := e.ClaimConstraints["tid"]; len(got) != 1 || got[0] != tid {
			t.Fatalf("tid constraint = %v", got)
		}
		e.Normalize()
		if err := e.Validate(IssuerValidation{JWKSURIPending: true}); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("entra pins the identity claims (nOAuth)", func(t *testing.T) {
		for _, m := range []map[string]string{{"user_id": "preferred_username"}, {"email": "upn"}, {"email_verified": "email_verified"}} {
			e := &ExternalIssuer{Issuer: "https://login.microsoftonline.com/" + tid + "/v2.0", ClaimMapping: m}
			if got := issuerCode(ApplyIssuerPreset(e, IssuerPresetEntra)); got != "invalid_claim_mapping" {
				t.Fatalf("%v: code = %q", m, got)
			}
		}
		e := &ExternalIssuer{Issuer: "https://login.microsoftonline.com/" + tid + "/v2.0", ClaimMapping: map[string]string{"user_id": "oid", "name": "given_name"}}
		if err := ApplyIssuerPreset(e, IssuerPresetEntra); err != nil || e.ClaimMapping["name"] != "given_name" {
			t.Fatalf("the pinned value itself and other keys are accepted: %v %v", err, e.ClaimMapping)
		}
	})
	t.Run("okta pins the identity claims", func(t *testing.T) {
		e := &ExternalIssuer{Issuer: "https://acme.okta.com", ClaimMapping: map[string]string{"user_id": "email"}}
		if got := issuerCode(ApplyIssuerPreset(e, IssuerPresetOkta)); got != "invalid_claim_mapping" {
			t.Fatalf("code = %q", got)
		}
	})
	for _, iss := range []string{
		"https://login.microsoftonline.com/common/v2.0",
		"https://login.microsoftonline.com/{tenantid}/v2.0",
		"https://login.microsoftonline.com/" + tid,
		"https://sts.windows.net/" + tid + "/",
	} {
		t.Run("entra refuses "+iss, func(t *testing.T) {
			e := &ExternalIssuer{Issuer: iss}
			if got := issuerCode(ApplyIssuerPreset(e, IssuerPresetEntra)); got != "invalid_issuer" {
				t.Fatalf("code = %q", got)
			}
		})
	}
	t.Run("entra refuses a conflicting tid pin", func(t *testing.T) {
		e := &ExternalIssuer{Issuer: "https://login.microsoftonline.com/" + tid + "/v2.0",
			ClaimConstraints: map[string][]string{"tid": {"other"}}}
		if got := issuerCode(ApplyIssuerPreset(e, IssuerPresetEntra)); got != "invalid_claim_constraints" {
			t.Fatalf("code = %q", got)
		}
	})
	t.Run("okta org server", func(t *testing.T) {
		e := &ExternalIssuer{Kind: IssuerKindPerson, Issuer: "https://acme.okta.com/"}
		if err := ApplyIssuerPreset(e, IssuerPresetOkta); err != nil {
			t.Fatal(err)
		}
		if e.Issuer != "https://acme.okta.com" || e.JWKSURI != "" {
			t.Fatalf("issuer %s jwks %s", e.Issuer, e.JWKSURI)
		}
		if len(e.Audiences) != 0 {
			t.Fatalf("audiences = %v; an ID-JAG's audience is ZeroID's issuer, never a row value", e.Audiences)
		}
		if e.ClaimMapping["user_id"] != "sub" {
			t.Fatal("Okta's user key is sub")
		}
	})
	t.Run("okta custom server", func(t *testing.T) {
		e := &ExternalIssuer{Issuer: "https://acme.okta.com/oauth2/aus1"}
		if err := ApplyIssuerPreset(e, IssuerPresetOkta); err != nil {
			t.Fatal(err)
		}
		if e.JWKSURI != "" {
			t.Fatalf("jwks %s", e.JWKSURI)
		}
	})
	t.Run("okta refuses a deeper path", func(t *testing.T) {
		if got := issuerCode(ApplyIssuerPreset(&ExternalIssuer{Issuer: "https://acme.okta.com/oauth2/aus1/extra"}, IssuerPresetOkta)); got != "invalid_issuer" {
			t.Fatalf("code = %q", got)
		}
	})
	t.Run("presets fill groups when unset", func(t *testing.T) {
		for preset, iss := range map[string]string{
			IssuerPresetEntra: "https://login.microsoftonline.com/" + tid + "/v2.0",
			IssuerPresetOkta:  "https://acme.okta.com",
		} {
			e := &ExternalIssuer{Kind: IssuerKindPerson, Issuer: iss}
			if err := ApplyIssuerPreset(e, preset); err != nil {
				t.Fatalf("%s: %v", preset, err)
			}
			if e.ClaimMapping["groups"] != "groups" {
				t.Fatalf("%s: claim_mapping.groups = %q, want groups", preset, e.ClaimMapping["groups"])
			}
		}
	})
	t.Run("presets keep a groups claim the admin set", func(t *testing.T) {
		for preset, iss := range map[string]string{
			IssuerPresetEntra: "https://login.microsoftonline.com/" + tid + "/v2.0",
			IssuerPresetOkta:  "https://acme.okta.com",
		} {
			e := &ExternalIssuer{Kind: IssuerKindPerson, Issuer: iss, ClaimMapping: map[string]string{"groups": "member_of"}}
			if err := ApplyIssuerPreset(e, preset); err != nil {
				t.Fatalf("%s: %v", preset, err)
			}
			if e.ClaimMapping["groups"] != "member_of" {
				t.Fatalf("%s: claim_mapping.groups = %q, want the admin's member_of", preset, e.ClaimMapping["groups"])
			}
		}
	})
	t.Run("an explicit empty groups turns groups off: no preset fill, stored as no mapping", func(t *testing.T) {
		for preset, iss := range map[string]string{
			IssuerPresetEntra: "https://login.microsoftonline.com/" + tid + "/v2.0",
			IssuerPresetOkta:  "https://acme.okta.com",
		} {
			for _, empty := range []string{"", " "} {
				e := &ExternalIssuer{Kind: IssuerKindPerson, Issuer: iss, ClaimMapping: map[string]string{"groups": empty}}
				if err := ApplyIssuerPreset(e, preset); err != nil {
					t.Fatalf("%s: %v", preset, err)
				}
				e.Normalize()
				if g, set := e.ClaimMapping["groups"]; set {
					t.Fatalf("%s: claim_mapping.groups = %q, want no mapping", preset, g)
				}
				if err := e.Validate(IssuerValidation{JWKSURIPending: true}); err != nil {
					t.Fatalf("%s: %v", preset, err)
				}
			}
		}
	})
	t.Run("unknown preset", func(t *testing.T) {
		if got := issuerCode(ApplyIssuerPreset(&ExternalIssuer{}, "auth0")); got != "invalid_preset" {
			t.Fatalf("code = %q", got)
		}
	})
}

func TestExternalIssuerConfigAudienceAndKind(t *testing.T) {
	c := ExternalIssuerConfig{Audience: "a", Audiences: []string{"b", "a", ""}}
	if got := c.AudienceList(); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("AudienceList = %v", got)
	}
	if c.EffectiveKind() != IssuerKindPerson {
		t.Fatal("a static issuer defaults to person")
	}
	c = ExternalIssuerConfig{Issuer: "https://i", JWKSURI: "https://i/k", Audiences: []string{"x"},
		ClaimMapping: map[string]string{"user_id": "sub"}, AllowedAccounts: []string{"a"}, Kind: "robot"}
	if err := c.Validate(); err == nil {
		t.Fatal("an unknown kind is refused")
	}
	c.Kind = IssuerKindWorkload
	if err := c.Validate(); err != nil {
		t.Fatalf("audiences alone satisfy the audience requirement: %v", err)
	}
}

// A reserved key wins over any other claim_mapping fault, whatever order the
// map iterates in.
func TestExternalIssuerValidate_ReservedKeyCodeIsDeterministic(t *testing.T) {
	for i := 0; i < 500; i++ {
		e := validRow()
		e.ClaimMapping = map[string]string{
			"user_id": "sub", "role": "groups", "sub": "x", "zzz": "y", "aaa": "z",
			"name": strings.Repeat("n", maxClaimNameBytes+1), "email": " ",
		}
		err := e.Validate(IssuerValidation{})
		if got := issuerCode(err); got != "claim_mapping_reserved" {
			t.Fatalf("iteration %d: code = %q (err %v), want claim_mapping_reserved", i, got, err)
		}
		if !strings.Contains(err.Error(), `"role"`) {
			t.Fatalf("iteration %d: %v does not name role", i, err)
		}
	}
}

func TestReservedMappingKeysIn(t *testing.T) {
	got := ReservedMappingKeysIn(map[string]string{"privilege_scope": "a", "user_id": "sub", "role": "b"})
	if fmt.Sprint(got) != "[role privilege_scope]" {
		t.Fatalf("got %v, want [role privilege_scope] in fixed order", got)
	}
	if got := ReservedMappingKeysIn(map[string]string{"user_id": "sub"}); len(got) != 0 {
		t.Fatalf("got %v, want none", got)
	}
}

func TestExternalIssuerValidate_FirstContact(t *testing.T) {
	cases := []struct {
		name           string
		mode           FirstContactMode
		project, owner string
		code           string
	}{
		{"off by default", "", "", "", ""},
		{"off keeps a stored mapping", FirstContactOff, "proj-1", "user-1", ""},
		{"discover with a project", FirstContactDiscover, "proj-1", "", ""},
		{"discover with a project and an owner", FirstContactDiscover, "proj-1", "user-1", ""},
		{"adopt with both", FirstContactAdopt, "proj-1", "user-1", ""},
		{"discover without a project", FirstContactDiscover, "", "user-1", "first_contact_mapping_required"},
		{"adopt without an owner", FirstContactAdopt, "proj-1", "", "first_contact_mapping_required"},
		{"adopt without a project", FirstContactAdopt, "", "user-1", "first_contact_mapping_required"},
		{"an unknown mode", "sometimes", "proj-1", "user-1", "invalid_first_contact"},
		{"a project that is not a path segment", FirstContactDiscover, "proj/1", "", "invalid_first_contact"},
		{"an over-long owner", FirstContactAdopt, "proj-1", strings.Repeat("u", 256), "invalid_first_contact"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validRow()
			e.FirstContact, e.FirstContactProjectID, e.FirstContactOwnerUserID = tc.mode, tc.project, tc.owner
			e.Normalize()
			err := e.Validate(IssuerValidation{})
			if tc.code == "" {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				if e.FirstContact == "" {
					t.Fatal("Normalize must default first_contact to off")
				}
				return
			}
			if got := issuerCode(err); got != tc.code {
				t.Fatalf("code = %q (%v), want %q", got, err, tc.code)
			}
		})
	}
}

// first_contact_credential_policy_id is the credential policy an adopt row
// assigns to the agents it adopts. Only an adopt row may name one; whether it
// exists in the row's project is the caller's check, against the database.
func TestExternalIssuerValidate_FirstContactPolicy(t *testing.T) {
	const policy = "11111111-2222-4333-8444-555555555555"
	cases := []struct {
		name           string
		mode           FirstContactMode
		project, owner string
		policy         string
		code           string
	}{
		{"adopt with a policy", FirstContactAdopt, "proj-1", "user-1", policy, ""},
		{"adopt without one", FirstContactAdopt, "proj-1", "user-1", "", ""},
		{"surrounding space is trimmed", FirstContactAdopt, "proj-1", "user-1", "  " + policy + " ", ""},
		{"discover with a policy", FirstContactDiscover, "proj-1", "", policy, "first_contact_policy_invalid"},
		{"off with a policy", FirstContactOff, "proj-1", "user-1", policy, "first_contact_policy_invalid"},
		{"off by default with a policy", "", "", "", policy, "first_contact_policy_invalid"},
		{"an over-long policy", FirstContactAdopt, "proj-1", "user-1", strings.Repeat("p", 256), "first_contact_policy_invalid"},
		{"adopt without an owner names the mapping first", FirstContactAdopt, "proj-1", "", policy, "first_contact_mapping_required"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validRow()
			e.FirstContact, e.FirstContactProjectID, e.FirstContactOwnerUserID = tc.mode, tc.project, tc.owner
			e.FirstContactCredentialPolicyID = tc.policy
			e.Normalize()
			err := e.Validate(IssuerValidation{})
			if tc.code == "" {
				if err != nil {
					t.Fatalf("want valid, got %v", err)
				}
				if e.FirstContactCredentialPolicyID != strings.TrimSpace(tc.policy) {
					t.Fatalf("policy = %q, want it trimmed", e.FirstContactCredentialPolicyID)
				}
				return
			}
			if got := issuerCode(err); got != tc.code {
				t.Fatalf("code = %q (%v), want %q", got, err, tc.code)
			}
		})
	}
}

func TestGCPWorkloadIssuer(t *testing.T) {
	gcpRow := func(emails ...string) *ExternalIssuer {
		e := &ExternalIssuer{AccountID: "acct-1", Kind: IssuerKindWorkload, Audiences: []string{"https://zeroid.example.com"},
			JWKSURI: "https://www.googleapis.com/oauth2/v3/certs"}
		if len(emails) > 0 {
			e.ClaimConstraints = map[string][]string{"email": emails}
		}
		return e
	}
	pin, ok := SharedPin(DefaultSharedIssuers, GoogleIssuer, IssuerKindWorkload)
	if !ok || pin != "email" {
		t.Fatalf("a Google workload row pins email, got %q %v", pin, ok)
	}
	operatorList := WithWorkloadPins([]SharedIssuer{{Issuer: GoogleIssuer, PinClaim: "hd"}}) // configured before workload_pin_claim existed
	if pin, _ := SharedPin(operatorList, GoogleIssuer, IssuerKindWorkload); pin != "email" {
		t.Fatalf("a list configured before workload_pin_claim still pins email for Google workload rows, got %q", pin)
	}
	if pin, _ := SharedPin(DefaultSharedIssuers, GoogleIssuer, IssuerKindPerson); pin != "hd" {
		t.Fatalf("a Google person row still pins hd, got %q", pin)
	}

	t.Run("the preset fills the issuer, RS256 and an hour's token age", func(t *testing.T) {
		e := gcpRow("agent@proj.iam.gserviceaccount.com")
		if err := ApplyIssuerPreset(e, IssuerPresetGCP); err != nil {
			t.Fatal(err)
		}
		e.Normalize()
		if e.Issuer != GoogleIssuer || e.MaxTokenAgeSeconds != 3600 || len(e.Algorithms) != 1 || e.Algorithms[0] != "RS256" {
			t.Fatalf("got issuer %q, age %d, algs %v", e.Issuer, e.MaxTokenAgeSeconds, e.Algorithms)
		}
		if err := e.Validate(IssuerValidation{PinClaim: "email"}); err != nil {
			t.Fatalf("a GCP row pinning a service account: %v", err)
		}
	})
	t.Run("the preset refuses a person row or another issuer", func(t *testing.T) {
		person := gcpRow()
		person.Kind = IssuerKindPerson
		if ApplyIssuerPreset(person, IssuerPresetGCP) == nil {
			t.Fatal("a person row took the gcp preset")
		}
		other := gcpRow()
		other.Issuer = "https://elsewhere.example"
		if ApplyIssuerPreset(other, IssuerPresetGCP) == nil {
			t.Fatal("the gcp preset took another issuer")
		}
	})
	t.Run("a Google workload row pins service accounts only", func(t *testing.T) {
		for _, emails := range [][]string{nil, {"alice@example.com"}, {"agent@proj.iam.gserviceaccount.com", "bob@gmail.com"}} {
			e := gcpRow(emails...)
			e.Issuer = GoogleIssuer
			e.MaxTokenAgeSeconds = 3600
			e.Normalize()
			if issuerCode(e.Validate(IssuerValidation{PinClaim: "email"})) != "invalid_claim_constraints" {
				t.Fatalf("emails %v were accepted", emails)
			}
		}
		for _, sa := range []string{"agent@proj.iam.gserviceaccount.com", "123-compute@developer.gserviceaccount.com", "proj@appspot.gserviceaccount.com"} {
			e := gcpRow(sa)
			e.Issuer = GoogleIssuer
			e.Normalize()
			if err := e.Validate(IssuerValidation{PinClaim: "email"}); err != nil {
				t.Fatalf("%s: %v", sa, err)
			}
		}
	})
	t.Run("a workload pin must name a customer claim", func(t *testing.T) {
		if ValidateSharedIssuers([]SharedIssuer{{Issuer: "https://x", PinClaim: "hd", WorkloadPinClaim: "aud"}}, false) == nil {
			t.Fatal("workload_pin_claim aud was accepted")
		}
	})
}

func TestGoogleWorkloadTokenCheck(t *testing.T) {
	const sa = "agent@proj.iam.gserviceaccount.com"
	legacy := &ExternalIssuer{Kind: IssuerKindWorkload, Issuer: GoogleIssuer,
		ClaimConstraints: map[string][]string{"hd": {"corp.com"}}} // written before email was the workload pin
	pinned := &ExternalIssuer{Kind: IssuerKindWorkload, Issuer: GoogleIssuer,
		ClaimConstraints: map[string][]string{"email": {sa}}}
	person := map[string]any{"email": "alice@corp.com", "hd": "corp.com"}

	if !legacy.RefusesGoogleWorkloadToken(person) {
		t.Fatal("a legacy hd row took a person's token as a workload's")
	}
	if !legacy.RefusesGoogleWorkloadToken(map[string]any{"email": sa}) {
		t.Fatal("a row that pins no service account took one")
	}
	if pinned.RefusesGoogleWorkloadToken(map[string]any{"email": sa}) {
		t.Fatal("a pinned service account was refused")
	}
	for _, claims := range []map[string]any{person, {"email": "other@proj.iam.gserviceaccount.com"}, {}} {
		if !pinned.RefusesGoogleWorkloadToken(claims) {
			t.Fatalf("%v was taken", claims)
		}
	}
	notGoogle := &ExternalIssuer{Kind: IssuerKindWorkload, Issuer: "https://oidc.eks.example"}
	if notGoogle.RefusesGoogleWorkloadToken(person) {
		t.Fatal("the check applies to Google's issuer only")
	}
	for _, bad := range []string{"Agent@proj.iam.gserviceaccount.com", "a@b@proj.iam.gserviceaccount.com"} {
		e := &ExternalIssuer{AccountID: "acct-1", Kind: IssuerKindWorkload, Issuer: GoogleIssuer, Audiences: []string{"https://zeroid.example.com"},
			JWKSURI: "https://www.googleapis.com/oauth2/v3/certs", ClaimConstraints: map[string][]string{"email": {bad}}}
		e.Normalize()
		if issuerCode(e.Validate(IssuerValidation{PinClaim: "email"})) != "invalid_claim_constraints" {
			t.Fatalf("%q was accepted: Google issues service-account emails lower case, with one @", bad)
		}
	}
	if ValidateSharedIssuers([]SharedIssuer{{Issuer: "https://x", PinClaim: "hd", WorkloadPinClaim: " email"}}, false) == nil {
		t.Fatal("a padded workload_pin_claim was accepted")
	}
}

// TestConstraintsMatchRequiresThePin: a row on a shared issuer that does not
// constrain its pinning claim matches no token.
func TestConstraintsMatchRequiresThePin(t *testing.T) {
	legacy := &ExternalIssuer{ClaimConstraints: map[string][]string{"hd": {"corp.com"}}}
	if legacy.ConstraintsMatch(map[string]any{"hd": "corp.com", "email": "alice@corp.com"}, "email") {
		t.Fatal("a row that does not constrain its pin matched")
	}
	pinned := &ExternalIssuer{ClaimConstraints: map[string][]string{"email": {"agent@p.iam.gserviceaccount.com"}}}
	if !pinned.ConstraintsMatch(map[string]any{"email": "agent@p.iam.gserviceaccount.com"}, "email") {
		t.Fatal("a pinned row did not match its own value")
	}
	if !(&ExternalIssuer{}).ConstraintsMatch(map[string]any{}, "") {
		t.Fatal("an unshared issuer's row with no constraints must match")
	}
}

// agentProviderRow turns the test row into a valid AAuth Agent Provider row.
func agentProviderRow(e *ExternalIssuer) {
	e.Kind, e.Audiences, e.ClaimMapping = IssuerKindAAuthAgentProvider, nil, map[string]string{}
	e.Algorithms = slices.Clone(AAuthAgentProviderAlgorithms)
}

// accepted_audience is refused on a shared issuer, whose tokens are not bound
// to one tenant, and as this server's own issuer or token endpoint.
func TestExternalIssuerValidate_AcceptedAudienceDeployment(t *testing.T) {
	const self = "https://auth.zeroid.example"
	cases := []struct {
		name     string
		accepted string
		v        IssuerValidation
		code     string
	}{
		{"a shared issuer", "1234567890123456", IssuerValidation{PinClaim: "repository_owner_id"}, "invalid_accepted_audience"},
		{"a shared issuer with none", "", IssuerValidation{PinClaim: "repository_owner_id"}, ""},
		{"this server's issuer", self, IssuerValidation{SelfIssuers: []string{self}}, "invalid_accepted_audience"},
		{"this server's issuer with a slash", self + "/", IssuerValidation{SelfIssuers: []string{self}}, "invalid_accepted_audience"},
		{"this server's token endpoint", self + "/oauth2/token", IssuerValidation{SelfIssuers: []string{self}}, "invalid_accepted_audience"},
		{"another value", "1234567890123456", IssuerValidation{SelfIssuers: []string{self}}, ""},
		{"the agent provider's own issuer", "https://ap.zeroid.example", IssuerValidation{SelfIssuers: []string{self, "https://ap.zeroid.example"}}, "invalid_accepted_audience"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validRow()
			e.Kind = IssuerKindWorkload
			e.AcceptedAudience = tc.accepted
			if tc.v.PinClaim != "" {
				e.ClaimConstraints = map[string][]string{tc.v.PinClaim: {"42"}}
			}
			e.Normalize()
			if got := issuerCode(e.Validate(tc.v)); got != tc.code {
				t.Fatalf("code = %q, want %q", got, tc.code)
			}
		})
	}
}

func TestExternalIssuerValidate_AcceptedAudience(t *testing.T) {
	cases := []struct {
		name     string
		kind     IssuerKind
		accepted string
		code     string
	}{
		{"a workload row with none", IssuerKindWorkload, "", ""},
		{"a person row with none", IssuerKindPerson, "", ""},
		{"a workspace id", IssuerKindWorkload, "1234567890123456", ""},
		{"a URL", IssuerKindWorkload, "https://platform.example/tenant/42", ""},
		{"at the length cap", IssuerKindWorkload, strings.Repeat("a", MaxAcceptedAudienceBytes), ""},
		{"on a person row", IssuerKindPerson, "1234567890123456", "invalid_accepted_audience"},
		{"over the length cap", IssuerKindWorkload, strings.Repeat("a", MaxAcceptedAudienceBytes+1), "invalid_accepted_audience"},
		{"surrounding space", IssuerKindWorkload, " 1234567890123456", "invalid_accepted_audience"},
		{"inner space", IssuerKindWorkload, "tenant 42", "invalid_accepted_audience"},
		{"a tab", IssuerKindWorkload, "tenant\t42", "invalid_accepted_audience"},
		{"a newline", IssuerKindWorkload, "tenant\n42", "invalid_accepted_audience"},
		{"a NUL byte", IssuerKindWorkload, "tenant\x0042", "invalid_accepted_audience"},
		{"a non-breaking space", IssuerKindWorkload, "tenant 42", "invalid_accepted_audience"},
		{"a zero-width space", IssuerKindWorkload, "tenant\u200b42", "invalid_accepted_audience"},
		{"invalid UTF-8", IssuerKindWorkload, "tenant\xff", "invalid_accepted_audience"},
		{"a star", IssuerKindWorkload, "*", "invalid_accepted_audience"},
		{"a trailing star", IssuerKindWorkload, "https://platform.example/*", "invalid_accepted_audience"},
		{"a question mark", IssuerKindWorkload, "tenant-?", "invalid_accepted_audience"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := validRow()
			e.Kind = tc.kind
			e.AcceptedAudience = tc.accepted
			e.Normalize()
			if e.AcceptedAudience != tc.accepted {
				t.Fatalf("Normalize changed accepted_audience to %q: it is refused, never trimmed", e.AcceptedAudience)
			}
			err := e.Validate(IssuerValidation{})
			if got := issuerCode(err); got != tc.code {
				t.Fatalf("code = %q (%v), want %q", got, err, tc.code)
			}
		})
	}
}
