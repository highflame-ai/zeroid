package service

import (
	"errors"
	"fmt"
	"slices"

	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// Exchange-only resources (service_tokens.exchange_only_resources) are
// audiences that only one service client may obtain, and only through the
// on-behalf exchange. An entry ending in "/" covers every resource under it,
// so a deployment can reserve a gateway namespace once and leave each
// integration's own audience under it out of the config. A third party that
// trusts ZeroID tokens for such an audience, such as a cloud platform's federation policy matching iss, aud and
// one subject claim, then trusts only tokens that service obtained on a
// caller's behalf: no agent can mint the audience itself and go around the
// service.
//
// This is the registry oauth_resource.go's header asks for before a resource
// may widen anything. Every other resource still only narrows.
//
// Such a token is an assertion to a third party, not an access token, so it is
// signed with typ "JWT" instead of the at+jwt access-token type (RFC 9068
// §2.1), whatever the identity policy's jwt_typ says. A federation endpoint
// may refuse an at+jwt assertion, as an access token presented as an identity
// assertion. It is never DPoP-bound (no cnf), because the third party receives
// no proof with it. Its exchange_only claim keeps ZeroID from accepting it
// back, also once its resource is no longer listed.
//
// The check runs on the aud IssueCredential is about to sign, not where
// `resource` is parsed, so it also covers audiences that arrive without a
// resource parameter: the admin issue route, refresh carry-over, ID-JAG,
// audience profiles, custom claims, grants registered from outside this
// package. Proof tokens, the only other tokens signed with the same keys, are
// checked in GenerateProofToken. A listed value is refused anywhere in
// a multi-valued aud, because a third party may accept a token when any one
// value matches.

// tokenTypeNotApplicable is the RFC 8693 §2.2.1 token_type of an issued token
// that is not an access token.
const tokenTypeNotApplicable = "N_A"

// ErrExchangeOnlyResource is the cause of a refusal to put an exchange-only
// resource in a token's audience.
var ErrExchangeOnlyResource = errors.New("resource is issued only through the on-behalf exchange")

// exchangeOnlyEntry is one exchange_only_resources entry and the client it
// is listed under.
type exchangeOnlyEntry struct{ resource, client string }

// setExchangeOnlyResources installs the entries. Nil or empty lists nothing.
// Safe to call while requests are served.
func (s *CredentialService) setExchangeOnlyResources(byClient map[string][]string) {
	var entries []exchangeOnlyEntry
	for client, resources := range byClient {
		for _, r := range resources {
			entries = append(entries, exchangeOnlyEntry{resource: r, client: client})
		}
	}
	if len(entries) == 0 {
		s.exchangeOnly.Store(nil)
		return
	}
	s.exchangeOnly.Store(&entries)
}

// IsExchangeOnly reports whether any of a token's audiences is listed as an
// exchange-only resource now. Such a token is an assertion this server issued
// for a third party, which holds it, so no endpoint may accept it back as an
// access token. Check domain.ClaimExchangeOnly too: it outlives the listing,
// and this covers assertions issued before the claim existed.
func (s *CredentialService) IsExchangeOnly(audiences []string) bool {
	entries := s.exchangeOnly.Load()
	if entries == nil {
		return false
	}
	return slices.ContainsFunc(audiences, func(aud string) bool {
		return slices.ContainsFunc(*entries, func(e exchangeOnlyEntry) bool { return ResourceCovers(e.resource, aud) })
	})
}

// checkExchangeOnly refuses any value in audiences that an exchange-only
// entry covers (ResourceCovers), unless onBehalfClient is the client that
// entry is listed under. onBehalfClient is non-empty only on the on-behalf
// exchange (see IssueRequest.onBehalfClientID). It also reports whether any
// value is an exchange-only resource it allowed, which means the token is the
// listed client's on-behalf exchange token. Both answers come from one
// snapshot of the entries, so a reload cannot make them disagree.
func (s *CredentialService) checkExchangeOnly(onBehalfClient string, audiences []string) (bool, error) {
	if s == nil {
		return false, nil // no credential service, so nothing is issued and nothing is listed
	}
	entries := s.exchangeOnly.Load()
	if entries == nil {
		return false, nil
	}
	covered := false
	for _, aud := range audiences {
		for _, e := range *entries {
			if !ResourceCovers(e.resource, aud) {
				continue
			}
			if onBehalfClient != "" && onBehalfClient == e.client {
				covered = true
				continue
			}
			return false, oauthBadRequestCause(oautherror.InvalidTarget,
				fmt.Sprintf("%q is issued only through the on-behalf exchange of the service that serves it", aud),
				ErrExchangeOnlyResource)
		}
	}
	return covered, nil
}
