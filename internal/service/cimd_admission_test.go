package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
)

func TestNormalizeCIMDAdmissionEntry(t *testing.T) {
	accepted := map[string]string{
		"app.example.com":           "app.example.com",
		"  App.Example.COM  ":       "app.example.com",
		"*.example.com":             "*.example.com",
		"*.Example.com":             "*.example.com",
		"*.apps.example.co.uk":      "*.apps.example.co.uk",
		"example.co.uk":             "example.co.uk",
		"xn--bcher-kva.example":     "xn--bcher-kva.example",
		"github.io":                 "github.io", // an exact host on a suffix admits that host alone
		"*.my-team.github.io":       "*.my-team.github.io",
		"*.internal.corp":           "*.internal.corp",
		"a-b.example.com":           "a-b.example.com",
		"1.2.3.example.com":         "1.2.3.example.com",
		"*.sub.vercel.app":          "*.sub.vercel.app",
		"*.city.kawasaki.jp":        "*.city.kawasaki.jp",        // an exception to the *.kawasaki.jp rule
		"*.myproj.uc.r.appspot.com": "*.myproj.uc.r.appspot.com", // one project; uc.r.appspot.com is the suffix
		"example.com":               "example.com",
		"mcp.client.example.dev":    "mcp.client.example.dev",
	}
	for in, want := range accepted {
		got, err := NormalizeCIMDAdmissionEntry(in)
		if err != nil {
			t.Errorf("%q: unexpected error %v", in, err)
			continue
		}
		if got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}

	refused := map[string]string{
		"":                                       "empty",
		"   ":                                    "empty",
		"https://app.example.com":                "scheme",
		"app.example.com:443":                    "port",
		"app.example.com/cb":                     "path",
		"user@app.example.com":                   "userinfo",
		"app.example.com?x=1":                    "query",
		"app example.com":                        "space",
		"127.0.0.1":                              "IPv4",
		"::1":                                    "IPv6",
		"[::1]":                                  "IPv6 bracketed",
		"localhost":                              "single label",
		"*":                                      "bare wildcard",
		"*.com":                                  "wildcard on an ICANN suffix",
		"*.co.uk":                                "wildcard on a two-label ICANN suffix",
		"*.github.io":                            "wildcard on a private suffix",
		"*.vercel.app":                           "wildcard on a private suffix",
		"*.blogspot.com":                         "wildcard on a private suffix",
		"*.r.appspot.com":                        "every child is a suffix (private wildcard rule)",
		"*.kawasaki.jp":                          "every child is a suffix (ICANN wildcard rule)",
		"*.compute.amazonaws.com":                "every child is a suffix (private wildcard rule)",
		"*.myapp.r.appspot.com":                  "a region-level name is itself a suffix",
		"app.*.example.com":                      "wildcard not first",
		"**.example.com":                         "double wildcard",
		"*example.com":                           "wildcard without a dot",
		"-app.example.com":                       "leading hyphen",
		"app-.example.com":                       "trailing hyphen",
		"app..example.com":                       "empty label",
		"example.com.":                           "trailing dot",
		"app_1.example.com":                      "underscore",
		"bücher.example":                         "non-ASCII",
		strings.Repeat("a", 64) + ".com":         "label too long",
		strings.Repeat("abcdefghi.", 26) + "com": "name too long",
	}
	for in, why := range refused {
		_, err := NormalizeCIMDAdmissionEntry(in)
		var ae *CIMDAdmissionError
		if !errors.As(err, &ae) {
			t.Errorf("%q (%s): want a *CIMDAdmissionError, got %v", in, why, err)
			continue
		}
		if ae.Code != "invalid_domain" {
			t.Errorf("%q (%s): code = %q, want invalid_domain", in, why, ae.Code)
		}
	}
}

func TestNormalizeCIMDAdmissionEntry_PunycodeHint(t *testing.T) {
	_, err := NormalizeCIMDAdmissionEntry("bücher.example")
	if err == nil || !strings.Contains(err.Error(), "punycode") {
		t.Fatalf("want a punycode hint, got %v", err)
	}
}

func TestNormalizeCIMDAdmissionEntries(t *testing.T) {
	got, err := NormalizeCIMDAdmissionEntries([]string{"b.example.com", "A.example.com", "a.example.com", "*.example.net"})
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"*.example.net", "a.example.com", "b.example.com"}
	if !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v (normalized, de-duplicated, sorted)", got, want)
	}

	if got, err := NormalizeCIMDAdmissionEntries(nil); err != nil || got == nil || len(got) != 0 {
		t.Fatalf("nil input: got %v, %v; want an empty, non-nil list", got, err)
	}

	// One bad entry refuses the whole list.
	if _, err := NormalizeCIMDAdmissionEntries([]string{"ok.example.com", "*.com"}); err == nil {
		t.Fatal("want the list refused when one entry is invalid")
	}

	// The limit counts distinct entries.
	var many []string
	for i := 0; i < maxCIMDAdmissionDomains; i++ {
		many = append(many, fmt.Sprintf("h%d.example.com", i), fmt.Sprintf("H%d.example.com", i))
	}
	if got, err := NormalizeCIMDAdmissionEntries(many); err != nil || len(got) != maxCIMDAdmissionDomains {
		t.Fatalf("%d distinct entries: got %d, %v", maxCIMDAdmissionDomains, len(got), err)
	}
	many = append(many, "one-more.example.com")
	_, err = NormalizeCIMDAdmissionEntries(many)
	var ae *CIMDAdmissionError
	if !errors.As(err, &ae) || ae.Code != "too_many_domains" {
		t.Fatalf("over the limit: got %v, want too_many_domains", err)
	}
}

func TestEvaluateCIMDAdmission(t *testing.T) {
	listed := func(domains ...string) *domain.CIMDAdmissionPolicy {
		return &domain.CIMDAdmissionPolicy{Mode: domain.CIMDAdmissionListed, Domains: domains}
	}
	const client = "https://app.example.com/client.json"

	cases := []struct {
		name        string
		policy      *domain.CIMDAdmissionPolicy
		clientID    string
		redirectURI string
		admitted    bool
		reason      string
		refusedHost string
	}{
		{name: "no policy is mode any", policy: nil, clientID: client, redirectURI: "https://evil.example/cb", admitted: true},
		{name: "mode any admits anything", policy: &domain.CIMDAdmissionPolicy{Mode: domain.CIMDAdmissionAny, Domains: []string{"other.example"}},
			clientID: client, redirectURI: "https://evil.example/cb", admitted: true},

		{name: "exact host listed", policy: listed("app.example.com"), clientID: client, admitted: true},
		{name: "host compared case-insensitively", policy: listed("app.example.com"), clientID: "https://APP.Example.com/client.json", admitted: true},
		{name: "host not listed", policy: listed("other.example.com"), clientID: client,
			reason: CIMDAdmissionReasonClientHostRefused, refusedHost: "app.example.com"},
		{name: "listed mode with no entries", policy: listed(), clientID: client,
			reason: CIMDAdmissionReasonNoDomainsListed, refusedHost: "app.example.com"},

		{name: "wildcard matches one level below", policy: listed("*.example.com"), clientID: client, admitted: true},
		{name: "wildcard matches deeper", policy: listed("*.example.com"), clientID: "https://a.b.example.com/c.json", admitted: true},
		{name: "wildcard does not match its base", policy: listed("*.example.com"), clientID: "https://example.com/c.json",
			reason: CIMDAdmissionReasonClientHostRefused, refusedHost: "example.com"},
		{name: "wildcard does not match a suffix that is not a label", policy: listed("*.example.com"), clientID: "https://evilexample.com/c.json",
			reason: CIMDAdmissionReasonClientHostRefused, refusedHost: "evilexample.com"},
		{name: "exact entry does not match a subdomain", policy: listed("example.com"), clientID: "https://app.example.com/c.json",
			reason: CIMDAdmissionReasonClientHostRefused, refusedHost: "app.example.com"},

		{name: "redirect on the client host needs no entry", policy: listed("app.example.com"), clientID: client,
			redirectURI: "https://app.example.com/callback", admitted: true},
		{name: "redirect on a listed host", policy: listed("app.example.com", "cb.example.net"), clientID: client,
			redirectURI: "https://cb.example.net/callback", admitted: true},
		{name: "redirect matched by a wildcard", policy: listed("app.example.com", "*.example.net"), clientID: client,
			redirectURI: "https://eu.cb.example.net/callback", admitted: true},
		{name: "redirect on an unlisted host", policy: listed("app.example.com"), clientID: client,
			redirectURI: "https://evil.example/cb", reason: CIMDAdmissionReasonRedirectRefused, refusedHost: "evil.example"},
		{name: "loopback redirect is exempt", policy: listed("app.example.com"), clientID: client,
			redirectURI: "http://127.0.0.1:53682/callback", admitted: true},
		{name: "localhost redirect is exempt", policy: listed("app.example.com"), clientID: client,
			redirectURI: "http://localhost:3000/callback", admitted: true},
		{name: "private-use scheme is exempt", policy: listed("app.example.com"), clientID: client,
			redirectURI: "com.example.app:/oauth/callback", admitted: true},
		{name: "plain http to a remote host is refused", policy: listed("app.example.com"), clientID: client,
			redirectURI: "http://app.example.com/callback", reason: CIMDAdmissionReasonRedirectInvalid},
		{name: "the client host is checked before the redirect", policy: listed("cb.example.net"), clientID: client,
			redirectURI: "https://cb.example.net/cb", reason: CIMDAdmissionReasonClientHostRefused, refusedHost: "app.example.com"},

		{name: "client_id that is not https", policy: listed("app.example.com"), clientID: "http://app.example.com/c.json",
			reason: CIMDAdmissionReasonClientIDInvalid},
		{name: "client_id that is not a URL", policy: listed("app.example.com"), clientID: "my-client",
			reason: CIMDAdmissionReasonClientIDInvalid},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			d := EvaluateCIMDAdmission(tc.policy, tc.clientID, tc.redirectURI)
			if d.Admitted != tc.admitted {
				t.Fatalf("admitted = %v, want %v (decision %+v)", d.Admitted, tc.admitted, d)
			}
			if d.Reason != tc.reason {
				t.Errorf("reason = %q, want %q", d.Reason, tc.reason)
			}
			if d.RefusedHost != tc.refusedHost {
				t.Errorf("refused host = %q, want %q", d.RefusedHost, tc.refusedHost)
			}
			if !d.Admitted && d.Description() == "" {
				t.Error("a refusal must carry a description")
			}
		})
	}
}

type fakeCIMDAdmissionStore struct {
	rows   map[string]*domain.CIMDAdmissionPolicy
	getErr error
}

func (f *fakeCIMDAdmissionStore) Get(_ context.Context, accountID string) (*domain.CIMDAdmissionPolicy, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	p, ok := f.rows[accountID]
	if !ok {
		return nil, nil
	}
	cp := *p
	return &cp, nil
}

func (f *fakeCIMDAdmissionStore) Upsert(_ context.Context, p *domain.CIMDAdmissionPolicy) error {
	if f.rows == nil {
		f.rows = map[string]*domain.CIMDAdmissionPolicy{}
	}
	cp := *p
	f.rows[p.AccountID] = &cp
	return nil
}

func TestCIMDAdmissionService(t *testing.T) {
	ctx := context.Background()
	store := &fakeCIMDAdmissionStore{}
	svc := NewCIMDAdmissionService(store)
	const client = "https://app.example.com/client.json"

	p, err := svc.Policy(ctx, "acct-a")
	if err != nil || p.Mode != domain.CIMDAdmissionAny || p.Domains == nil || len(p.Domains) != 0 {
		t.Fatalf("default policy = %+v, %v; want mode any with an empty list", p, err)
	}

	if _, err := svc.SetPolicy(ctx, "acct-a", "closed", nil, "admin"); err == nil {
		t.Fatal("want an unknown mode refused")
	} else if ae := (*CIMDAdmissionError)(nil); !errors.As(err, &ae) || ae.Code != "invalid_mode" {
		t.Fatalf("unknown mode: got %v, want invalid_mode", err)
	}

	stored, err := svc.SetPolicy(ctx, "acct-a", domain.CIMDAdmissionListed, []string{"App.Example.com", "app.example.com"}, "admin")
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(stored.Domains, []string{"app.example.com"}) || stored.UpdatedBy != "admin" {
		t.Fatalf("stored = %+v", stored)
	}

	// The policy is per account: acct-b has none and admits everything.
	for account, want := range map[string]bool{"acct-a": true, "acct-b": true} {
		d, err := svc.Check(ctx, account, client, "")
		if err != nil || d.Admitted != want {
			t.Fatalf("%s: decision %+v, %v", account, d, err)
		}
	}
	d, err := svc.Check(ctx, "acct-a", "https://other.example.org/c.json", "")
	if err != nil || d.Admitted {
		t.Fatalf("acct-a must refuse an unlisted host: %+v, %v", d, err)
	}
	d, err = svc.Check(ctx, "acct-b", "https://other.example.org/c.json", "")
	if err != nil || !d.Admitted {
		t.Fatalf("acct-b has no policy and must admit: %+v, %v", d, err)
	}

	// A store failure is an error, never an admission.
	store.getErr = errors.New("db down")
	if _, err := svc.Check(ctx, "acct-a", client, ""); err == nil {
		t.Fatal("want the store error returned so callers fail closed")
	}

	// A nil service admits: unit tests that build handlers by hand rely on it.
	var none *CIMDAdmissionService
	if d, err := none.Check(ctx, "acct-a", client, ""); err != nil || !d.Admitted {
		t.Fatalf("nil service: %+v, %v", d, err)
	}
}
