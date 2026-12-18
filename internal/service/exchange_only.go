package service

import (
	"errors"
	"fmt"

	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// Exchange-only resources (service_tokens.exchange_only_resources) are
// audiences that only one service client may obtain, and only through the
// on-behalf exchange. A third party that trusts ZeroID tokens for such an
// audience, such as a cloud platform's federation policy matching iss, aud and
// one subject claim, then trusts only tokens that service obtained on a
// caller's behalf: no agent can mint the audience itself and go around the
// service.
//
// This is the registry oauth_resource.go's header asks for before a resource
// may widen anything. Every other resource still only narrows.
//
// The check runs on the aud IssueCredential is about to sign, not where
// `resource` is parsed, so it also covers audiences that arrive without a
// resource parameter: the admin issue route, refresh carry-over, ID-JAG,
// audience profiles, custom claims, grants registered from outside this
// package. Proof tokens, the only other tokens signed with the same keys, are
// checked in GenerateProofToken. A listed value is refused anywhere in
// a multi-valued aud, because a third party may accept a token when any one
// value matches.

// ErrExchangeOnlyResource is the cause of a refusal to put an exchange-only
// resource in a token's audience.
var ErrExchangeOnlyResource = errors.New("resource is issued only through the on-behalf exchange")

// setExchangeOnlyResources installs the resource → client map. Nil or empty
// lists nothing. Safe to call while requests are served.
func (s *CredentialService) setExchangeOnlyResources(byClient map[string][]string) {
	if len(byClient) == 0 {
		s.exchangeOnly.Store(nil)
		return
	}
	owners := make(map[string]string)
	for client, resources := range byClient {
		for _, r := range resources {
			owners[r] = client
		}
	}
	s.exchangeOnly.Store(&owners)
}

// checkExchangeOnly refuses any value in audiences that is an exchange-only
// resource, unless onBehalfClient is the client it is listed under.
// onBehalfClient is non-empty only on the on-behalf exchange (see
// IssueRequest.onBehalfClientID).
func (s *CredentialService) checkExchangeOnly(onBehalfClient string, audiences []string) error {
	if s == nil {
		return nil // no credential service, so nothing is issued and nothing is listed
	}
	owners := s.exchangeOnly.Load()
	if owners == nil {
		return nil
	}
	for _, aud := range audiences {
		owner, listed := (*owners)[aud]
		if !listed || (onBehalfClient != "" && onBehalfClient == owner) {
			continue
		}
		return oauthBadRequestCause(oautherror.InvalidTarget,
			fmt.Sprintf("%q is issued only through the on-behalf exchange of the service that serves it", aud),
			ErrExchangeOnlyResource)
	}
	return nil
}
