package service

import (
	"context"
	"fmt"
	"net"
	"net/url"
	"slices"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/highflame-ai/zeroid/domain"
)

// Per-account CIMD admission.
//
// The deployment-wide cimd.allowed_domains list runs when a document resolves,
// before the person signs in, so it cannot say what one account wants: a CIMD
// client carries no tenant, and a tenant named in the request is chosen by the
// caller. This policy is checked once the tenant is known, from the resolved
// principal at /oauth2/authorize and from the refresh token's family at the
// token endpoint. Both lists must admit a client.
//
// draft-ietf-oauth-client-id-metadata-document-03 §10.8 leaves domain trust to
// the authorization server and names "*.example.com" style allowlists; §4.4 and
// §10.2 let it restrict redirect_uris relative to the client_id. docs/cimd.md
// ("Per-account admission") is the contract.

// maxCIMDAdmissionDomains bounds one account's list. The migration holds the
// same bound.
const maxCIMDAdmissionDomains = 100

// maxCIMDAdmissionHostLength is the longest DNS name (RFC 1035 §2.3.4).
const maxCIMDAdmissionHostLength = 253

// Reasons a CIMDAdmissionDecision refuses. Stable: an admin surface and a
// consent screen read them.
const (
	CIMDAdmissionReasonClientIDInvalid   = "client_id_invalid"
	CIMDAdmissionReasonNoDomainsListed   = "no_domains_listed"
	CIMDAdmissionReasonClientHostRefused = "client_id_host_not_listed"
	CIMDAdmissionReasonRedirectRefused   = "redirect_host_not_listed"
	CIMDAdmissionReasonRedirectInvalid   = "redirect_uri_invalid"
)

// CIMDAdmissionError is a refused write, with a stable code for the admin API.
type CIMDAdmissionError struct {
	Code    string
	Message string
}

func (e *CIMDAdmissionError) Error() string { return e.Message }

// CIMDAdmissionDecision is the result of checking one client against one
// account's policy.
type CIMDAdmissionDecision struct {
	Admitted bool
	Mode     domain.CIMDAdmissionMode
	// Reason is one of the CIMDAdmissionReason* values when Admitted is false.
	Reason string
	// RefusedHost is the host the policy did not admit, when there is one.
	RefusedHost string
}

// Description is the human-readable refusal, safe to return to the caller: it
// names only the host the caller itself presented.
func (d CIMDAdmissionDecision) Description() string {
	switch d.Reason {
	case CIMDAdmissionReasonNoDomainsListed:
		return "this account admits no client metadata document clients"
	case CIMDAdmissionReasonClientHostRefused:
		return fmt.Sprintf("this account does not admit client metadata documents from %s", d.RefusedHost)
	case CIMDAdmissionReasonRedirectRefused:
		return fmt.Sprintf("this account does not admit redirects to %s for this client", d.RefusedHost)
	case CIMDAdmissionReasonRedirectInvalid:
		return "the redirect_uri cannot be checked against this account's client admission policy"
	case CIMDAdmissionReasonClientIDInvalid:
		return "the client_id is not a client metadata document URL"
	default:
		return ""
	}
}

// CIMDAdmissionStore is the persistence CIMDAdmissionService needs.
type CIMDAdmissionStore interface {
	Get(ctx context.Context, accountID string) (*domain.CIMDAdmissionPolicy, error)
	Upsert(ctx context.Context, p *domain.CIMDAdmissionPolicy) error
}

// CIMDAdmissionService reads, writes and evaluates per-account policies.
//
// A nil *CIMDAdmissionService admits every client. NewServer always wires
// one; the nil case exists for unit tests that build handlers by hand.
type CIMDAdmissionService struct {
	store CIMDAdmissionStore
}

// NewCIMDAdmissionService returns a service over store.
func NewCIMDAdmissionService(store CIMDAdmissionStore) *CIMDAdmissionService {
	return &CIMDAdmissionService{store: store}
}

// Policy returns the account's stored policy, or the default (mode any, no
// entries) when it has none.
func (s *CIMDAdmissionService) Policy(ctx context.Context, accountID string) (*domain.CIMDAdmissionPolicy, error) {
	p, err := s.store.Get(ctx, accountID)
	if err != nil {
		return nil, err
	}
	if p == nil {
		return &domain.CIMDAdmissionPolicy{AccountID: accountID, Mode: domain.CIMDAdmissionAny, Domains: []string{}}, nil
	}
	if p.Domains == nil {
		p.Domains = []string{}
	}
	return p, nil
}

// SetPolicy validates and stores the account's policy. Entries are
// normalized, de-duplicated and sorted. Every entry is checked, and the first
// refusal is returned as a *CIMDAdmissionError.
func (s *CIMDAdmissionService) SetPolicy(
	ctx context.Context, accountID string, mode domain.CIMDAdmissionMode, entries []string, actor string,
) (*domain.CIMDAdmissionPolicy, error) {
	if !mode.IsValid() {
		return nil, &CIMDAdmissionError{Code: "invalid_mode", Message: fmt.Sprintf("mode must be %q or %q", domain.CIMDAdmissionAny, domain.CIMDAdmissionListed)}
	}
	domains, err := NormalizeCIMDAdmissionEntries(entries)
	if err != nil {
		return nil, err
	}
	p := &domain.CIMDAdmissionPolicy{AccountID: accountID, Mode: mode, Domains: domains, UpdatedBy: actor}
	if err := s.store.Upsert(ctx, p); err != nil {
		return nil, err
	}
	return p, nil
}

// Check evaluates the account's policy for a client_id and, when not empty, a
// redirect_uri. It never fetches the client's document. An error means the
// policy could not be read; callers fail closed on it.
func (s *CIMDAdmissionService) Check(ctx context.Context, accountID, clientID, redirectURI string) (CIMDAdmissionDecision, error) {
	if s == nil {
		return CIMDAdmissionDecision{Admitted: true, Mode: domain.CIMDAdmissionAny}, nil
	}
	p, err := s.store.Get(ctx, accountID)
	if err != nil {
		return CIMDAdmissionDecision{}, err
	}
	return EvaluateCIMDAdmission(p, clientID, redirectURI), nil
}

// EvaluateCIMDAdmission applies p to a client. A nil p is mode any.
//
// In mode listed:
//  1. the client_id host must match an entry;
//  2. an https redirect_uri must be on the client_id host or match an entry;
//  3. a redirect_uri that delivers only to the person's own device (loopback
//     http, a private-use scheme; RedirectDeliversLocally) is exempt from 2.
//
// The client's jwks_uri is already held to the client_id host at document
// resolution, so it needs no check here.
func EvaluateCIMDAdmission(p *domain.CIMDAdmissionPolicy, clientID, redirectURI string) CIMDAdmissionDecision {
	if p == nil || p.Mode != domain.CIMDAdmissionListed {
		return CIMDAdmissionDecision{Admitted: true, Mode: domain.CIMDAdmissionAny}
	}
	refuse := func(reason, host string) CIMDAdmissionDecision {
		return CIMDAdmissionDecision{Mode: domain.CIMDAdmissionListed, Reason: reason, RefusedHost: host}
	}

	u, err := url.Parse(clientID)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return refuse(CIMDAdmissionReasonClientIDInvalid, "")
	}
	clientHost := strings.ToLower(u.Hostname())
	if len(p.Domains) == 0 {
		return refuse(CIMDAdmissionReasonNoDomainsListed, clientHost)
	}
	if !cimdAdmissionListMatches(p.Domains, clientHost) {
		return refuse(CIMDAdmissionReasonClientHostRefused, clientHost)
	}

	if redirectURI != "" && !RedirectDeliversLocally(redirectURI) {
		ru, err := url.Parse(redirectURI)
		if err != nil || ru.Scheme != "https" || ru.Hostname() == "" {
			return refuse(CIMDAdmissionReasonRedirectInvalid, "")
		}
		redirectHost := strings.ToLower(ru.Hostname())
		if redirectHost != clientHost && !cimdAdmissionListMatches(p.Domains, redirectHost) {
			return refuse(CIMDAdmissionReasonRedirectRefused, redirectHost)
		}
	}

	return CIMDAdmissionDecision{Admitted: true, Mode: domain.CIMDAdmissionListed}
}

// cimdAdmissionListMatches reports whether host matches any normalized entry.
func cimdAdmissionListMatches(entries []string, host string) bool {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	for _, e := range entries {
		if cimdAdmissionEntryMatches(e, host) {
			return true
		}
	}
	return false
}

// cimdAdmissionEntryMatches compares one normalized entry with a lower-case
// host. A wildcard matches every host below its base, at any depth, and never
// the base itself.
func cimdAdmissionEntryMatches(entry, host string) bool {
	if base, ok := strings.CutPrefix(entry, "*."); ok {
		return strings.HasSuffix(host, "."+base)
	}
	return host == entry
}

// NormalizeCIMDAdmissionEntries normalizes, de-duplicates and sorts a list of
// entries, refusing the whole list on the first invalid entry or when it is
// longer than the limit.
func NormalizeCIMDAdmissionEntries(entries []string) ([]string, error) {
	seen := make(map[string]struct{}, len(entries))
	out := make([]string, 0, len(entries))
	for _, raw := range entries {
		e, err := NormalizeCIMDAdmissionEntry(raw)
		if err != nil {
			return nil, err
		}
		if _, dup := seen[e]; dup {
			continue
		}
		seen[e] = struct{}{}
		out = append(out, e)
	}
	if len(out) > maxCIMDAdmissionDomains {
		return nil, &CIMDAdmissionError{Code: "too_many_domains",
			Message: fmt.Sprintf("an account may list at most %d domains (got %d)", maxCIMDAdmissionDomains, len(out))}
	}
	slices.Sort(out)
	return out, nil
}

// NormalizeCIMDAdmissionEntry returns the canonical form of one entry: a
// lower-case host, or "*." and a lower-case domain.
//
// Refused:
//   - anything that is not a bare DNS name: a scheme, port, path, query,
//     user information, or whitespace inside the name;
//   - an IP literal;
//   - a single-label name such as "localhost" (loopback redirects need no
//     entry, they are exempt);
//   - a non-ASCII name: write an internationalized name in its punycode form;
//   - a wildcard whose base is a public suffix, from the ICANN or the private
//     section of the Public Suffix List. "*.com" admits every .com host, and
//     "*.github.io" or "*.vercel.app" admits every site anyone publishes there,
//     which is the opposite of naming a vetted party;
//   - a wildcard whose base is covered by a wildcard rule of the list, such
//     as "*.r.appspot.com" or "*.kawasaki.jp": the base is not a suffix
//     itself, but every name one label below it is.
func NormalizeCIMDAdmissionEntry(raw string) (string, error) {
	invalid := func(msg string) error {
		return &CIMDAdmissionError{Code: "invalid_domain", Message: fmt.Sprintf("%q: %s", strings.TrimSpace(raw), msg)}
	}

	e := strings.ToLower(strings.TrimSpace(raw))
	if e == "" {
		return "", invalid("an entry must not be empty")
	}
	host, wildcard := strings.CutPrefix(e, "*.")
	if strings.ContainsAny(host, "/:@?#[]\\ \t") {
		return "", invalid("write a host name or *.domain, with no scheme, port or path")
	}
	if strings.Contains(host, "*") {
		return "", invalid("a wildcard is allowed only as the first label, as in *.example.com")
	}
	if net.ParseIP(host) != nil {
		return "", invalid("an IP address is not allowed; list the host name")
	}
	if len(host) > maxCIMDAdmissionHostLength {
		return "", invalid("the host name is too long")
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return "", invalid("write a fully qualified host name, such as app.example.com")
	}
	for _, l := range labels {
		if !validDNSLabel(l) {
			if hasNonASCII(l) {
				return "", invalid("write an internationalized name in its punycode (xn--) form")
			}
			return "", invalid("not a valid host name")
		}
	}
	if wildcard {
		if isPublicSuffix(host) || isPublicSuffix(pslProbeLabel+"."+host) {
			return "", invalid("a wildcard on a public suffix admits every site published under it")
		}
		return "*." + host, nil
	}
	return host, nil
}

// pslProbeLabel is a label that names no exception rule of the Public Suffix
// List. A wildcard rule ("*.r.appspot.com") makes every name one label below
// its base a public suffix, so probing one such name finds it.
const pslProbeLabel = "x0-probe"

// isPublicSuffix reports whether name is itself a public suffix.
func isPublicSuffix(name string) bool {
	suffix, _ := publicsuffix.PublicSuffix(name)
	return suffix == name
}

// validDNSLabel reports whether l is a letter-digit-hyphen label of 1 to 63
// characters that does not start or end with a hyphen (RFC 1123 §2.1).
func validDNSLabel(l string) bool {
	if l == "" || len(l) > 63 || l[0] == '-' || l[len(l)-1] == '-' {
		return false
	}
	for i := 0; i < len(l); i++ {
		c := l[i]
		if (c < 'a' || c > 'z') && (c < '0' || c > '9') && c != '-' {
			return false
		}
	}
	return true
}

func hasNonASCII(s string) bool {
	for i := 0; i < len(s); i++ {
		if s[i] >= 0x80 {
			return true
		}
	}
	return false
}
