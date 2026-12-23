package service

import (
	"context"
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
)

func TestUniquenessConflict(t *testing.T) {
	row := func(id, acct string, kind domain.IssuerKind, key string) *domain.ExternalIssuer {
		return &domain.ExternalIssuer{ID: id, AccountID: acct, Kind: kind, ConstraintsKey: key, Enabled: true}
	}
	disabled := func(r *domain.ExternalIssuer) *domain.ExternalIssuer { r.Enabled = false; return r }
	held := func(r *domain.ExternalIssuer) *domain.ExternalIssuer { now := time.Now(); r.HeldSince = &now; return r }
	cases := []struct {
		name     string
		existing []*domain.ExternalIssuer
		cand     *domain.ExternalIssuer
		shared   bool
		want     bool
	}{
		{name: "first row", cand: row("", "a", domain.IssuerKindPerson, "")},
		{name: "second account, unique issuer", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindPerson, "")},
			cand: row("", "b", domain.IssuerKindPerson, ""), want: true},
		{name: "second account, unique issuer, other kind", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindPerson, "")},
			cand: row("", "b", domain.IssuerKindWorkload, ""), want: true},
		{name: "same account, other kind", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindPerson, "")},
			cand: row("", "a", domain.IssuerKindWorkload, "")},
		{name: "same account, same kind", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindPerson, "")},
			cand: row("", "a", domain.IssuerKindPerson, ""), want: true},
		{name: "shared, second account, other kind", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindWorkload, "k1")},
			cand: row("", "b", domain.IssuerKindPerson, "k2"), shared: true},
		{name: "update ignores itself", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindPerson, "")},
			cand: row("1", "a", domain.IssuerKindPerson, "")},
		{name: "another account's disabled row holds nothing", existing: []*domain.ExternalIssuer{disabled(row("1", "a", domain.IssuerKindPerson, ""))},
			cand: row("", "b", domain.IssuerKindPerson, "")},
		{name: "a disabled candidate conflicts with nothing", existing: []*domain.ExternalIssuer{row("1", "a", domain.IssuerKindPerson, "")},
			cand: disabled(row("", "b", domain.IssuerKindPerson, ""))},
		{name: "a row once enabled keeps its issuer while disabled", existing: []*domain.ExternalIssuer{held(disabled(row("1", "a", domain.IssuerKindPerson, "")))},
			cand: row("", "b", domain.IssuerKindPerson, ""), want: true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pin := ""
			if tc.shared {
				pin = "hd"
			}
			if got := uniquenessConflict(tc.existing, tc.cand, pin); got != tc.want {
				t.Fatalf("conflict = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestAgentProviderConflict: several accounts may trust one AAuth Agent
// Provider while none has first contact on; with first contact on a row
// holds it alone; other kinds keep the customer-unique rule.
func TestAgentProviderConflict(t *testing.T) {
	ap := func(id, acct string, fc domain.FirstContactMode) *domain.ExternalIssuer {
		return &domain.ExternalIssuer{ID: id, AccountID: acct, Kind: domain.IssuerKindAAuthAgentProvider, Enabled: true, FirstContact: fc}
	}
	off, adopt := domain.FirstContactOff, domain.FirstContactAdopt
	workload := &domain.ExternalIssuer{ID: "w", AccountID: "a", Kind: domain.IssuerKindWorkload, Enabled: true}
	cases := []struct {
		name     string
		existing []*domain.ExternalIssuer
		cand     *domain.ExternalIssuer
		want     bool
	}{
		{name: "a second account, both off", existing: []*domain.ExternalIssuer{ap("1", "a", off)}, cand: ap("", "b", off)},
		{name: "a second account while the first adopts", existing: []*domain.ExternalIssuer{ap("1", "a", adopt)}, cand: ap("", "b", off), want: true},
		{name: "first contact on while another account holds it", existing: []*domain.ExternalIssuer{ap("1", "a", off)}, cand: ap("2", "b", adopt), want: true},
		{name: "first contact on, alone", existing: []*domain.ExternalIssuer{ap("1", "a", adopt)}, cand: ap("1", "a", adopt)},
		{name: "a second row in one account", existing: []*domain.ExternalIssuer{ap("1", "a", off)}, cand: ap("", "a", off), want: true},
		{name: "another account's workload row", existing: []*domain.ExternalIssuer{workload}, cand: ap("", "b", off), want: true},
		{name: "a workload row against another account's provider", existing: []*domain.ExternalIssuer{ap("1", "b", off)},
			cand: &domain.ExternalIssuer{AccountID: "a", Kind: domain.IssuerKindWorkload, Enabled: true}, want: true},
		{name: "same account, another kind", existing: []*domain.ExternalIssuer{workload}, cand: ap("", "a", adopt)},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := uniquenessConflict(tc.existing, tc.cand, ""); got != tc.want {
				t.Fatalf("conflict = %v, want %v", got, tc.want)
			}
		})
	}
}

func jwksServer(t *testing.T, status int, body string) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return srv
}

func testJWKS(t *testing.T, kid string) string {
	t.Helper()
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return jwksOf(t, kid, &priv.PublicKey)
}

// jwksOf is a JWKS holding pub under kid.
func jwksOf(t *testing.T, kid string, pub crypto.PublicKey) string {
	t.Helper()
	key, err := jwk.Import[jwk.Key](pub)
	if err != nil {
		t.Fatal(err)
	}
	_ = key.Set(jwk.KeyIDKey, kid)
	set := jwk.NewSet()
	_ = set.AddKey(key)
	raw, _ := json.Marshal(set)
	return string(raw)
}

// issuerServer serves a discovery document at /.well-known/openid-configuration
// naming docIssuer (the server's own URL when empty) and keys at /keys.
func issuerServer(t *testing.T, docIssuer string, keysStatus int, keysBody string) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/.well-known/openid-configuration":
			iss := docIssuer
			if iss == "" {
				iss = srv.URL
			}
			_ = json.NewEncoder(w).Encode(map[string]string{"issuer": iss, "jwks_uri": srv.URL + "/keys"})
		case "/keys":
			w.WriteHeader(keysStatus)
			_, _ = w.Write([]byte(keysBody))
		default:
			http.NotFound(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestExternalIssuerCheckAgentProvider: an AAuth Agent Provider is found
// through /.well-known/aauth-agent.json, and only keys of an algorithm AAuth
// supports count. Which those are is aauth's algorithm table: the test
// follows it, so adding an algorithm (RS256, ML-DSA-65) changes no test here.
func TestExternalIssuerCheckAgentProvider(t *testing.T) {
	svc := NewExternalIssuerService(nil, nil, nil, ExternalIssuerServiceConfig{
		Store: IssuerStoreDB, AllowPrivateEndpoints: true, HTTPClient: http.DefaultClient,
	})
	serve := func(t *testing.T, keys string) *httptest.Server {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/.well-known/aauth-agent.json":
				_ = json.NewEncoder(w).Encode(map[string]string{"issuer": srv.URL, "jwks_uri": srv.URL + "/keys"})
			case "/keys":
				_, _ = w.Write([]byte(keys))
			default:
				http.NotFound(w, r)
			}
		}))
		t.Cleanup(srv.Close)
		return srv
	}
	edPub, _, _ := ed25519.GenerateKey(rand.Reader)
	ecPriv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	rsaPriv, _ := rsa.GenerateKey(rand.Reader, 2048)
	xPriv, _ := ecdh.X25519().GenerateKey(rand.Reader)
	keys := map[string]crypto.PublicKey{
		"Ed25519": edPub, "P-256": &ecPriv.PublicKey, "RSA": &rsaPriv.PublicKey,
		"X25519": xPriv.PublicKey(), // key agreement only: never a signing algorithm
	}
	ctx := context.Background()
	kind := domain.IssuerKindAAuthAgentProvider
	counted := 0 // keys of a supported algorithm: the test means nothing without one
	for name, pub := range keys {
		got, err := svc.Check(ctx, serve(t, jwksOf(t, "k", pub)).URL, kind)
		alg := aauth.AlgFor(pub)
		switch {
		case err != nil:
			t.Errorf("%s: %v", name, err)
		case alg != "" && (got.Error != "" || got.KeyCount != 1 || got.KIDs[0] != "k"):
			t.Errorf("%s, an %s key, is not counted: %+v", name, alg, got)
		case alg == "" && got.Error != "jwks_empty":
			t.Errorf("%s, which no AAuth algorithm uses, was counted: %+v", name, got)
		}
		if alg != "" {
			counted++
		}
	}
	if counted == 0 {
		t.Fatal("no key of a supported algorithm was checked")
	}
	if got, _ := svc.Check(ctx, serve(t, jwksOf(t, "k", edPub)).URL, ""); got.Error == "" {
		t.Errorf("a person row reads openid-configuration, which this server does not serve: %+v", got)
	}
}

func TestExternalIssuerCheck(t *testing.T) {
	svc := NewExternalIssuerService(nil, nil, nil, ExternalIssuerServiceConfig{
		Store: IssuerStoreDB, AllowPrivateEndpoints: true, HTTPClient: http.DefaultClient,
	})
	ctx := context.Background()

	t.Run("discovery, then keys", func(t *testing.T) {
		srv := issuerServer(t, "", http.StatusOK, testJWKS(t, "k1"))
		got, err := svc.Check(ctx, srv.URL, "")
		if err != nil {
			t.Fatal(err)
		}
		if !got.Reachable || got.KeyCount != 1 || got.KIDs[0] != "k1" || got.Error != "" || got.JWKSURI != srv.URL+"/keys" {
			t.Fatalf("check = %+v", got)
		}
	})
	t.Run("a discovery document naming another issuer is refused", func(t *testing.T) {
		srv := issuerServer(t, "https://victim.example", http.StatusOK, testJWKS(t, "k1"))
		got, _ := svc.Check(ctx, srv.URL, "")
		if got.Error != "discovery_issuer_mismatch" || got.Reachable {
			t.Fatalf("check = %+v", got)
		}
	})
	t.Run("no discovery document", func(t *testing.T) {
		srv := issuerServer(t, "", http.StatusOK, "")
		got, _ := svc.Check(ctx, srv.URL+"/nothing-here", "")
		if got.Error != "discovery_unreachable" {
			t.Fatalf("check = %+v", got)
		}
	})
	t.Run("upstream key error body is not echoed", func(t *testing.T) {
		srv := issuerServer(t, "", http.StatusInternalServerError, "secret internal detail")
		got, _ := svc.Check(ctx, srv.URL, "")
		raw, _ := json.Marshal(got)
		if got.Reachable || got.Error != "jwks_unreachable" || strings.Contains(string(raw), "secret") {
			t.Fatalf("check = %s", raw)
		}
	})
	t.Run("empty keys", func(t *testing.T) {
		srv := issuerServer(t, "", http.StatusOK, `{"keys":[]}`)
		got, _ := svc.Check(ctx, srv.URL, "")
		if got.Error != "jwks_empty" {
			t.Fatalf("check = %+v", got)
		}
	})
	t.Run("an invalid issuer is an error", func(t *testing.T) {
		_, err := svc.Check(ctx, "ftp://x", "")
		var apiErr *IssuerAPIError
		if !errors.As(err, &apiErr) || apiErr.Code != "invalid_issuer" || apiErr.Status != http.StatusBadRequest {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("the default client refuses a private address", func(t *testing.T) {
		guarded := NewExternalIssuerService(nil, nil, nil, ExternalIssuerServiceConfig{Store: IssuerStoreDB})
		got, err := guarded.Check(ctx, "https://127.0.0.1:1", "")
		if err != nil {
			t.Fatal(err)
		}
		if got.Error != "discovery_unreachable" {
			t.Fatalf("check = %+v; a private address is not told apart (no internal-DNS oracle)", got)
		}
	})
	t.Run("discovery does not follow redirects", func(t *testing.T) {
		target := issuerServer(t, "", http.StatusOK, testJWKS(t, "k1"))
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+r.URL.Path, http.StatusFound)
		}))
		defer redirector.Close()
		got, _ := svc.Check(ctx, redirector.URL, "")
		if got.Error != "discovery_unreachable" {
			t.Fatalf("check = %+v", got)
		}
	})
}

func TestExternalIssuerConfigModeRefusesWrites(t *testing.T) {
	svc := NewExternalIssuerService(nil, nil, nil, ExternalIssuerServiceConfig{
		StaticIssuers: []domain.ExternalIssuerConfig{{Issuer: "https://i", Audience: "a", AllowedAccounts: []string{"acct"}}},
	})
	_, _, err := svc.Create(context.Background(), "acct", "u", IssuerInput{})
	var apiErr *IssuerAPIError
	if !errors.As(err, &apiErr) || apiErr.Code != "issuer_store_config" {
		t.Fatalf("err = %v", err)
	}
	list, err := svc.List(context.Background(), "acct")
	if err != nil || len(list) != 1 || list[0].Source != domain.IssuerSourceConfig {
		t.Fatalf("config mode lists static entries read-only: %v %v", list, err)
	}
	if other, _ := svc.List(context.Background(), "other"); len(other) != 0 {
		t.Fatal("another account does not see the entry")
	}
}

func TestIdentityJWKS(t *testing.T) {
	priv, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	pemStr := pkixPEM(t, &priv.PublicKey)
	raw, err := identityJWKS(&domain.Identity{ID: "id-1", PublicKeyPEM: pemStr})
	if err != nil {
		t.Fatal(err)
	}
	set, err := jwk.Parse(raw)
	if err != nil || set.Len() != 1 {
		t.Fatalf("set = %s, err %v", raw, err)
	}
	if _, err := identityJWKS(&domain.Identity{ID: "id-2"}); err == nil {
		t.Fatal("an identity with no key has no JWKS")
	}
}

func TestUniquenessConflict_SharedPin(t *testing.T) {
	row := func(id, acct string, c map[string][]string) *domain.ExternalIssuer {
		return &domain.ExternalIssuer{ID: id, AccountID: acct, Kind: domain.IssuerKindPerson, ClaimConstraints: c, Enabled: true}
	}
	a := row("1", "a", map[string][]string{"hd": {"acme.com"}, "groups": {"y"}})
	for name, tc := range map[string]struct {
		c    map[string][]string
		want bool
	}{
		"same pin":                               {map[string][]string{"hd": {"acme.com"}}, true},
		"same pin, other constraints differ":     {map[string][]string{"hd": {"acme.com"}, "groups": {"x"}}, true},
		"pin values intersect":                   {map[string][]string{"hd": {"acme.com", "beta.com"}}, true},
		"disjoint pin":                           {map[string][]string{"hd": {"beta.com"}}, false},
		"disjoint pin, same optional constraint": {map[string][]string{"hd": {"beta.com"}, "groups": {"y"}}, false},
	} {
		t.Run(name, func(t *testing.T) {
			if got := uniquenessConflict([]*domain.ExternalIssuer{a}, row("", "b", tc.c), "hd"); got != tc.want {
				t.Fatalf("conflict = %v, want %v", got, tc.want)
			}
		})
	}
}

// TestExternalIssuerCreateRefusesReservedMapping: role and privilege_scope are
// reserved claim_mapping keys, refused with 400 claim_mapping_reserved before
// anything is fetched or stored. The service has no
// repository, so a refusal that came later than validation would panic.
func TestExternalIssuerCreateRefusesReservedMapping(t *testing.T) {
	svc := NewExternalIssuerService(nil, nil, nil, ExternalIssuerServiceConfig{Store: IssuerStoreDB})
	for _, key := range []string{"role", "privilege_scope"} {
		t.Run(key, func(t *testing.T) {
			_, _, err := svc.Create(context.Background(), "acct", "u", IssuerInput{
				Kind:         domain.IssuerKindPerson,
				Issuer:       "https://acme.okta.com",
				ClaimMapping: map[string]string{"user_id": "sub", key: "groups"},
			})
			var apiErr *IssuerAPIError
			if !errors.As(err, &apiErr) || apiErr.Status != http.StatusBadRequest || apiErr.Code != "claim_mapping_reserved" {
				t.Fatalf("err = %v (%+v), want 400 claim_mapping_reserved", err, apiErr)
			}
		})
	}
}
