package service

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// Workload assertions are the tokens a workload's
// platform signs for it in place of a secret: an AWS STS web identity token,
// a Kubernetes service account token, a SPIFFE JWT-SVID. These checks are
// shared by the federated client_credentials grant and the AAuth agent
// provider (internal/aauth/agentprovider), so a platform token means the same
// thing at both endpoints and is spent in one replay namespace: it cannot be
// redeemed once at each.

// WorkloadAssertion is a workload assertion that has passed every check but
// has not been spent.
type WorkloadAssertion struct {
	// Entry is the enabled workload issuer row the assertion verified under.
	Entry *ExternalIssuerEntry
	// Subject is the assertion's sub: an AWS role ARN,
	// system:serviceaccount:<ns>:<name>, a SPIFFE ID.
	Subject string
	// ExpiresAt is the assertion's exp.
	ExpiresAt time.Time
	// Claims are the assertion's verified claims, which first contact
	// records an allowlisted subset of.
	Claims map[string]any
	// ReplayKey names the assertion in the shared single-use store: keyed on
	// (iss, sub, jti), because a Kubernetes subject repeats across clusters,
	// so the subject alone does not name one client.
	ReplayKey string
	// WAG is true when the assertion's signed JWS typ marks it as a Workload
	// Authorization Grant (oauth-wag+jwt). The AAuth Agent Provider reads it
	// to keep such an enrollment from outliving the platform's grant.
	WAG bool
	// PlatformAudience is true when aud was the row's accepted_audience, not
	// a name of this server: the token is the workload's own credential on
	// its platform. The AAuth Agent Provider enrolls no refresh key from it.
	PlatformAudience bool
}

// errUnverifiedWorkload marks the generic refusal of a workload assertion
// before its signature has verified, which answers in client_credentials'
// terms. A caller with its own generic answer recognizes it with errors.Is.
var errUnverifiedWorkload = errors.New("workload assertion refused before verification")

// unverifiedWorkload is that refusal.
func unverifiedWorkload(cause error) error {
	return oauthUnauthorized("invalid client credentials", errors.Join(errUnverifiedWorkload, cause))
}

// LookupWorkloadIssuer and the pre-verification refusals keep the
// client_credentials wording ("invalid client credentials") that grant has
// always returned; other callers map every pre-verification refusal to their
// own single generic answer, so the wording never reaches their clients.
//
// The accepted audiences are this server's issuer and token endpoint at every
// caller, plus a row's own accepted_audience under that row alone: platforms
// mint for "ZeroID", not for one of its endpoints, and the shared single-use
// namespace is what stops one token being redeemed at two.

// LookupWorkloadIssuer reports whether assertion was issued by an enabled
// workload issuer row, and returns its entry. An assertion whose iss names no
// workload row (a registered client's own private_key_jwt) returns ok=false.
// An iss that does name workload rows but matches none usably is refused here:
// explicit issuer configuration wins, it is never guessed around.
func (s *OAuthService) LookupWorkloadIssuer(ctx context.Context, assertion string) (*ExternalIssuerEntry, bool, error) {
	if assertion == "" || s.externalIssuerRegistry == nil || !s.externalIssuerRegistry.DBMode() {
		return nil, false, nil
	}
	peeked, err := jwt.ParseInsecure([]byte(assertion))
	if err != nil {
		return nil, false, nil
	}
	iss, ok := peeked.Issuer()
	if !ok || iss == "" {
		return nil, false, nil
	}
	entry, err := s.externalIssuerRegistry.ResolveWorkload(ctx, iss, tokenClaimsAsMap(peeked))
	switch {
	case err == nil:
		return entry, true, nil
	case errors.Is(err, ErrUnknownExternalIssuer), errors.Is(err, errIssuerNotWorkload):
		return nil, false, nil
	case errors.Is(err, errIssuerLookupFailed):
		return nil, false, oauthServerError("failed to resolve the client assertion's issuer", err)
	default:
		// Disabled, constraints unmet, or ambiguous. The assertion is not
		// verified yet, so the refusal is the generic one an unknown client
		// gets: a distinct answer would tell an unsigned probe which issuers,
		// and which claim values, an account trusts. The reason goes to the log.
		log.Info().Str("issuer", iss).Err(err).Msg("federated client assertion refused before verification")
		return nil, false, unverifiedWorkload(err)
	}
}

// VerifyWorkloadAssertion runs every check on a workload assertion except
// spending it: signature against the row's JWKS, iss, the row's audiences and
// claim constraints, sub, a single aud naming this server, the row's lifetime
// cap and a usable jti. afterAudience, when set, runs once the audience has
// been checked and before the lifetime is; it lets a caller keep its own
// checks in the order it has always made them. field names the request
// parameter in error descriptions.
//
// extraAudiences are further values that name this server, accepted as aud
// beside its issuer and token endpoint: the AAuth Agent Provider's issuer,
// when it has its own host. The row's accepted_audience, when set, is
// accepted too, under this row alone.
func (s *OAuthService) VerifyWorkloadAssertion(ctx context.Context, assertion string, entry *ExternalIssuerEntry,
	field string, afterAudience func(sub string) error, extraAudiences ...string,
) (*WorkloadAssertion, error) {
	if entry == nil || entry.Row == nil {
		return nil, oauthServerError("no workload issuer row to verify against", nil)
	}
	row := entry.Row

	// The row's accepted_audience passes both audience checks below.
	rowAudiences := s.serverAudienceAliases(entry.Config.AudienceList())
	if row.AcceptedAudience != "" {
		rowAudiences = append(rowAudiences, row.AcceptedAudience)
	}

	// Signature against the row's JWKS, iss, the row's audiences, its claim
	// constraints, sub, exp and iat present, and the row's token-age cap. A row
	// that lists this server's issuer also accepts its token endpoint, and the
	// reverse: both name this server (serverAudienceAliases).
	verified, err := validateExternalAssertion(ctx, assertion, entry, field, requirePlainSub, rowAudiences...)
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) && oe.HTTPStatus >= http.StatusInternalServerError {
			// A server-side failure keeps its status, so the client retries
			// rather than giving up, but not its description: that can name
			// the issuer ("failed to load JWKS for issuer ..."), which an
			// unsigned probe must not learn is trusted.
			log.Warn().Str("issuer", row.Issuer).Err(err).
				Msg("federated client assertion could not be verified")
			return nil, &OAuthError{Code: oe.Code, Description: federatedAuthUnavailable, HTTPStatus: oe.HTTPStatus, err: err}
		}
		return nil, refuseUnverifiedWorkload(row, errorDescription(err), err)
	}

	// A workload row on Google takes only the service accounts it pins: a
	// row written before email was Google's workload pin would otherwise
	// take a person's Google ID token. The generic refusal, as before
	// verification: the reason names which accounts a row trusts.
	if row.RefusesGoogleWorkloadToken(tokenClaimsAsMap(verified)) {
		return nil, refuseUnverifiedWorkload(row, "not a service account this Google workload row pins", nil)
	}

	// D8: aud is single-valued and names this server: its issuer or its
	// token endpoint (RFC 7523 §3). STS lets one token carry up to ten
	// audiences, and a token minted for several servers, or for a broad
	// audience such as a cluster's API server, can be replayed at each. The
	// one exception is the row's own accepted_audience, still single-valued.
	aud, _ := verified.Audience()
	if len(aud) != 1 {
		return nil, oauthUnauthorized(field+" aud must name exactly one audience", nil)
	}
	namesServer := s.acceptedClientAssertionAudiences()[aud[0]] || slices.Contains(extraAudiences, aud[0])
	// A value naming this server (in any spelling) is never a platform
	// audience, even on a row written before accepted_audience refused one.
	rowAccepts := row.AcceptedAudience != "" && aud[0] == row.AcceptedAudience &&
		!domain.NamesServer(aud[0], append([]string{s.issuer}, extraAudiences...)...)
	if !rowAccepts && !namesServer {
		return nil, oauthUnauthorized(field+" aud must be this server's issuer or token endpoint", nil)
	}

	sub, _ := verified.Subject()
	if afterAudience != nil {
		if err := afterAudience(sub); err != nil {
			return nil, err
		}
	}

	// The assertion's whole lifetime, iat to exp, is capped by the row's
	// max_token_age_seconds (600 s by default). That fits STS's 300 s default
	// and Kubernetes' 600 s minimum, and refuses a long-lived token at any
	// point in its life, not only while it is fresh.
	// validateExternalAssertion has required exp and iat, and the row's age
	// cap (validated to 1..3600 s) is always set.
	exp, _ := verified.Expiration()
	iat, _ := verified.IssuedAt()
	maxLifetime := time.Duration(row.MaxTokenAgeSeconds) * time.Second
	if exp.Sub(iat) > maxLifetime {
		return nil, oauthUnauthorized(fmt.Sprintf(
			"%s lifetime exceeds the issuer's %s", field, maxLifetime), nil)
	}
	// The single-use key is the jti when the token has one, else the token's
	// signed claims: a Google service-account ID token, an Entra token or a
	// SPIFFE JWT-SVID may carry no jti. The claims, not the token string: an
	// ECDSA signature is malleable, so anyone can make a second valid token
	// string from the same claims without the key, and the base64 of a part
	// can be spelled more than one way. A token is spent once either way.
	jti, ok := verified.JwtID()
	if !ok || jti == "" {
		msg, err := jws.Parse([]byte(assertion))
		if err != nil {
			return nil, oauthUnauthorized(field+" is not a compact JWS", err)
		}
		sum := sha256.Sum256(msg.Payload())
		jti = "claims-sha256:" + base64.RawURLEncoding.EncodeToString(sum[:])
	} else if len(jti) > maxClientAssertionJTILength {
		return nil, oauthUnauthorized(fmt.Sprintf(
			"%s jti exceeds %d characters", field, maxClientAssertionJTILength), nil)
	}

	return &WorkloadAssertion{
		Entry:            entry,
		Subject:          sub,
		ExpiresAt:        exp,
		Claims:           tokenClaimsAsMap(verified),
		ReplayKey:        clientAssertionReplayKey("federated\x00"+row.Issuer+"\x00"+sub, jti),
		WAG:              isWAGAssertion(assertion),
		PlatformAudience: rowAccepts,
	}, nil
}

// refuseUnverifiedWorkload is the refusal for an assertion whose signature
// has not verified: the generic one an unknown client gets, with the reason in
// the log. A distinct answer would tell an unsigned probe that its iss and
// claims matched an enabled row.
func refuseUnverifiedWorkload(row *domain.ExternalIssuer, reason string, cause error) error {
	log.Info().Str("issuer", row.Issuer).Str("reason", reason).Err(cause).
		Msg("federated client assertion refused before verification")
	return unverifiedWorkload(cause)
}

// ReleaseWorkloadAssertion forgets a spent assertion after a server-side
// failure minted nothing, so a retry with the same platform token works: a
// Kubernetes or STS token can't be re-signed on demand. Best effort.
func (s *OAuthService) ReleaseWorkloadAssertion(ctx context.Context, wa *WorkloadAssertion) {
	if wa == nil {
		return
	}
	s.releaseClientAssertion(ctx, wa.ReplayKey)
}

// ResolveWorkloadAgent returns the active identity an enabled binding maps
// the assertion's subject to, under its issuer row. grant
// labels the unmatched-agent and adoption metrics. The assertion must have
// been spent: an unbound subject is handled as the row's first_contact says,
// exactly as at the federated client_credentials grant, so a platform token
// means the same thing at both endpoints.
func (s *OAuthService) ResolveWorkloadAgent(ctx context.Context, wa *WorkloadAssertion, grant string) (*domain.Identity, error) {
	if wa == nil || wa.Entry == nil || wa.Entry.Row == nil {
		return nil, oauthServerError("no workload assertion to resolve", nil)
	}
	row := wa.Entry.Row
	firstContact := s.firstContactFor(row, wa.Subject, grant, wa.Claims, nil)
	return s.bindFederatedAgent(ctx, row, wa.Subject, nil, grant, firstContact)
}

// AAuthAgentGrant labels the AAuth Person Server's resolution of a remote
// agent in first-contact records and the unmatched-agent metrics.
const AAuthAgentGrant = "aauth_agent"

// ErrAAuthAgentUnbound is SelectAAuthAgentRow's refusal of an agent no
// account that trusts its Agent Provider has bound.
var ErrAAuthAgentUnbound = errors.New("no account that trusts this Agent Provider has bound the agent")

// SelectAAuthAgentRow chooses, among the rows of the accounts that trust a
// remote Agent Provider (ExternalIssuerRegistry.AgentProviderRows), the
// one an agent belongs to, by its agent identifier, before its token is
// verified: the caller then verifies the token with that row's key set
// alone, so the account and the keys that vouch for the agent are one row's.
// With one row it is that row. With several (none has first contact on: see
// agentProviderConflict) it is the one whose enabled binding names the
// agent; an agent none has bound is ErrAAuthAgentUnbound.
func (s *OAuthService) SelectAAuthAgentRow(ctx context.Context, rows []*domain.ExternalIssuer, agentID string) (*domain.ExternalIssuer, error) {
	if len(rows) == 1 {
		return rows[0], nil
	}
	if s.issuerBindings == nil {
		return nil, errors.New("credential bindings are not configured")
	}
	ids := make([]string, len(rows))
	for i, row := range rows {
		ids[i] = row.ID
	}
	bound, err := s.issuerBindings.EnabledBindingIssuers(ctx, ids, agentID)
	if err != nil {
		return nil, fmt.Errorf("reading the agent's credential binding: %w", err)
	}
	switch len(bound) {
	case 1:
		return rows[slices.Index(ids, bound[0])], nil
	case 0:
		return nil, ErrAAuthAgentUnbound
	}
	return nil, errors.New("several accounts bind the same agent")
}

// ResolveAAuthAgent returns the active identity an enabled binding maps a
// remote AAuth agent to under row (SelectAAuthAgentRow's choice): the
// subject key is the verified agent token's agent identifier (sub). An
// unbound agent is handled as the row's first_contact says, as a workload
// is: under adopt, it is owned by the row's first_contact_owner_user_id.
func (s *OAuthService) ResolveAAuthAgent(ctx context.Context, row *domain.ExternalIssuer, agentID string) (*domain.Identity, error) {
	if row == nil || row.Kind != domain.IssuerKindAAuthAgentProvider {
		return nil, oauthServerError("not an AAuth Agent Provider row", nil)
	}
	firstContact := s.firstContactFor(row, agentID, AAuthAgentGrant, map[string]any{"sub": agentID}, nil)
	return s.bindFederatedAgent(ctx, row, agentID, nil, AAuthAgentGrant, firstContact)
}

// WorkloadGrant is what a workload's identity may be issued on its own
// authority: its governing policy, the requested scopes narrowed to its
// ceilings, and the lifetime.
type WorkloadGrant struct {
	Policy *domain.CredentialPolicy
	Scopes []string
	TTL    int
}

// ResolveWorkloadGrant narrows requestedScope to identity's policy and row
// ceilings. With neither set it refuses: a workload with no scope limit would
// otherwise be issued whatever the request names, an admin scope included. With
// token.scope_rules=enforce on a request whose scope trace was started (the
// federated client assertion), rules A and B bound it instead: a request
// that names no scope is issued an identity-only token, and a named scope
// that no ceiling lists is refused. A request with no trace (off mode, or a
// path the rules do not evaluate) keeps the refusal.
func (s *OAuthService) ResolveWorkloadGrant(ctx context.Context, identity *domain.Identity, requestedScope string) (*WorkloadGrant, error) {
	policy, err := s.ResolveWorkloadPolicy(ctx, identity)
	if err != nil {
		return nil, err
	}
	// The request's scope trace, when one was started, records both ceilings.
	trace := scopeTraceFrom(ctx)
	policyScopes, rowScopes := identityScopeCeilings(policy, identity)
	if len(policyScopes) == 0 && !identity.ScopeCeilingRestricts() {
		refusal := oauthBadRequest(oautherror.InvalidScope,
			"the agent has no scope limit: set allowed_scopes on its identity or credential policy")
		if !trace.issuesNoScopeLimit(refusal) {
			return nil, refusal
		}
	}
	trace.ceiling(policyCeilingName(ownerIdentity, false), policyScopes)
	trace.identityCeiling(ceilingIdentityScopes, identity)
	scopes, err := grantIdentityScopes(requestedScope, identity, policyScopes, rowScopes)
	if err != nil {
		return nil, err
	}
	return &WorkloadGrant{Policy: policy, Scopes: scopes, TTL: federatedAccessTokenTTL(policy)}, nil
}

// ResolveWorkloadPolicy returns identity's governing credential policy: its
// own, else the tenant default.
func (s *OAuthService) ResolveWorkloadPolicy(ctx context.Context, identity *domain.Identity) (*domain.CredentialPolicy, error) {
	policy, err := s.identitySvc.ResolveCredentialPolicy(ctx, identity)
	if err != nil {
		return nil, oauthServerError("failed to resolve identity credential policy", err)
	}
	return policy, nil
}

// ResolveBoundWorkloadAgent returns the active identity an enabled binding
// maps subject to under row, as ResolveWorkloadAgent does for a verified
// assertion, but with no first contact: it re-checks an enrollment made
// earlier with a platform token (the AAuth two-key refresh), which must not
// register anything. claims are that token's verified claims, checked
// against the row's constraints as they are now. A disabled row refuses.
func (s *OAuthService) ResolveBoundWorkloadAgent(ctx context.Context, row *domain.ExternalIssuer, subject string, claims map[string]any, grant string) (*domain.Identity, error) {
	if row == nil || !row.Enabled {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "the agent's workload issuer is no longer enabled")
	}
	pin := ""
	if s.externalIssuerRegistry != nil {
		pin, _ = domain.SharedPin(s.externalIssuerRegistry.shared, row.Issuer, row.Kind)
	}
	if !row.ConstraintsMatch(claims, pin) || row.RefusesGoogleWorkloadToken(claims) {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "the agent's workload issuer no longer admits the platform token it enrolled with")
	}
	return s.bindFederatedAgent(ctx, row, subject, nil, grant, nil)
}

// SingleUseSkew is how long the shared single-use store keeps a key past the
// expiresAt it is spent with.
const SingleUseSkew = clientAssertionClockSkew

// SpendSingleUse records key as used until expiresAt in the shared
// single-use store. A second spend, at any endpoint, returns dpop.ErrReplay;
// any other error is the store's.
func (s *OAuthService) SpendSingleUse(ctx context.Context, key string, expiresAt time.Time) error {
	if s.clientAssertionReplay == nil {
		return oauthServerError("client assertion replay store is not configured", nil)
	}
	return s.clientAssertionReplay.Insert(ctx, key, expiresAt.Add(clientAssertionClockSkew))
}
