package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// The Workload Authorization Grant (WAG, draft-carleton-workload-authz-grant):
// a workload hosted on a platform, an AI agent being the motivating case,
// presents a JWT its platform's Workload Identity Provider (WIP) signed for it
// as an RFC 7523 §2.1 authorization grant on the jwt-bearer grant. The WIP is
// trusted once, as a workload issuer row; the workload itself is never
// registered in advance.
//
// It is the workload path ZeroID already has (federated client assertions,
// the AAuth Agent Provider) presented as a grant rather than as client
// authentication, so it reuses that path whole: the row, its keys, claim
// constraints and lifetime cap, the single aud naming this server, the
// binding from (row, sub) to an identity, first contact for an agent seen for
// the first time, and the shared single-use store, so one platform token is
// redeemed once whichever endpoint it reaches. What the draft adds:
//
//   - The JWS typ is oauth-wag+jwt, and only an assertion carrying it takes
//     this path (§5.1). A WIP must not give the type to any other JWT, and an
//     assertion carrying it is refused as a client assertion and as an ID
//     token, so a grant is never read as something else.
//   - jti is required (§5.1), not only honoured when present.
//   - Scope is asserted in the JWT's scope claim. The AS may grant a subset
//     (§5.2). ZeroID narrows it to the identity's ceilings as on every
//     workload grant, and a request's scope parameter may narrow it further.
//   - No client authentication and no client registration (§5.2).
//   - No refresh token, and no access token that outlives the assertion
//     (§5.2, RFC 7521 §4.1).
//   - Refusals are invalid_grant (RFC 7523 §3.1), not invalid_client.

const (
	// WAGTyp is the JWS typ header of a Workload Authorization Grant.
	WAGTyp = "oauth-wag+jwt"

	// WAGGrantProfile is the authorization grant profile URN advertised in
	// the AS metadata's authorization_grant_profiles_supported (§7).
	WAGGrantProfile = "urn:ietf:params:oauth:grant-profile:wag"

	// GrantProfileClaim names, on a token minted from a grant profile, the
	// profile it was minted from.
	GrantProfileClaim = "grant_profile"

	// federatedGrantWAG names this path in the unmatched-agent and adoption
	// metrics and in the first-contact record.
	federatedGrantWAG = "wag"

	// wagNotAccepted is the one answer for every refusal before the
	// assertion's signature has verified, whatever the reason: a distinct
	// answer would tell an unsigned probe which issuers and claim values an
	// account trusts. The reason goes to the log. It still says who can act
	// on it (§5.3): the AS administrator, who trusts WIPs, or the platform,
	// which signs the assertion.
	wagNotAccepted = "the workload authorization grant was not accepted: its issuer is not a Workload Identity Provider this server trusts, or the assertion did not verify"

	// wagUnavailable is the description of a server-side failure to verify
	// a WAG, such as an issuer whose keys cannot be fetched. The detail,
	// which names the issuer, goes to the log.
	wagUnavailable = "the workload authorization grant cannot be verified right now; retry"

	// maxWAGNicknameLength is the longest nickname (§5.1, SHOULD be 64
	// characters or fewer) first contact takes as an agent's name.
	maxWAGNicknameLength = 64
)

// isWAGAssertion reports whether assertion's JWS typ header marks it as a
// Workload Authorization Grant. The header is read unverified here; it is
// part of the signed protected header, so the assertion that later verifies
// is the one that carried it.
func isWAGAssertion(assertion string) bool {
	hdr, ok := decodeJWTHeader(assertion)
	return ok && hdr.Typ == WAGTyp
}

// AcceptsWorkloadAuthorizationGrants reports whether this server can redeem a
// WAG: only workload issuer rows (federation.issuer_store: db) can name a
// Workload Identity Provider.
func (s *OAuthService) AcceptsWorkloadAuthorizationGrants() bool {
	return s != nil && s.externalIssuerRegistry != nil && s.externalIssuerRegistry.DBMode()
}

// wagBearer redeems a Workload Authorization Grant on the jwt-bearer grant.
func (s *OAuthService) wagBearer(ctx context.Context, req TokenRequest) (*domain.AccessToken, error) {
	if !s.AcceptsWorkloadAuthorizationGrants() {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "this server accepts no workload authorization grants")
	}
	// The grant is the workload's whole credential, and the draft gives a
	// client nothing to mean here (§5.2). A request that also authenticates
	// a client is one ZeroID would have to guess about, so it is refused.
	if req.ClientSecret != "" || req.ClientAssertion != "" {
		return nil, oauthBadRequest(oautherror.InvalidRequest, "a workload authorization grant takes no client authentication")
	}

	entry, ok, err := s.LookupWorkloadIssuer(ctx, req.Assertion)
	if err != nil {
		return nil, wagRefusal(err)
	}
	if !ok {
		log.Info().Str("reason", "the assertion's iss names no workload issuer row").
			Msg("workload authorization grant refused before verification")
		return nil, oauthBadRequest(oautherror.InvalidGrant, wagNotAccepted)
	}

	wa, err := s.VerifyWorkloadAssertion(ctx, req.Assertion, entry, "assertion", nil)
	if err != nil {
		return nil, wagRefusal(err)
	}
	// VerifyWorkloadAssertion keys a token with no jti on its claims, for
	// platforms that issue none. A WAG must carry one (§5.1).
	if wa.JWTID == "" {
		return nil, oauthBadRequest(oautherror.InvalidGrant, "assertion missing required jti claim")
	}
	// Checked before the assertion is spent: it reads only the assertion and
	// the request, so the same refusal would follow every replay anyway.
	requestedScope, err := wagRequestedScope(wa.Claims, req.Scope)
	if err != nil {
		return nil, err
	}

	// Single use, spent once the assertion has passed every check and before
	// the binding is read, so a captured assertion cannot replay the binding
	// and adoption refusals (and their events). The store is the one the
	// federated client_credentials grant and /ap/token spend in.
	if err := s.SpendSingleUse(ctx, wa.ReplayKey, wa.ExpiresAt); err != nil {
		if errors.Is(err, dpop.ErrReplay) {
			return nil, oauthBadRequest(oautherror.InvalidGrant, "assertion has already been used (replay)")
		}
		var oe *OAuthError
		if errors.As(err, &oe) {
			return nil, err
		}
		return nil, oauthServerError("workload authorization grant replay check failed", err)
	}

	accessToken, err := s.mintWAG(ctx, req, wa, requestedScope)
	if err != nil && federatedServerFailure(err) {
		// Nothing was minted and the caller was told to retry: release the
		// jti so the retry is not refused as a replay. Refusals keep it spent.
		s.ReleaseWorkloadAssertion(ctx, wa)
	}
	return accessToken, err
}

// mintWAG resolves the agent a verified, spent WAG names and mints its token.
func (s *OAuthService) mintWAG(ctx context.Context, req TokenRequest, wa *WorkloadAssertion, requestedScope string) (*domain.AccessToken, error) {
	identity, err := s.ResolveWorkloadAgent(ctx, wa, federatedGrantWAG)
	if err != nil {
		return nil, err
	}
	if err := federatedTenant(identity, req.AccountID, req.ProjectID); err != nil {
		return nil, err
	}
	// The draft gives the workload no client_id (§5.2). The token names the
	// (WIP, sub) pair as the federated path does: sub alone is unique only
	// within its WIP (§4).
	clientID := federatedClientID(wa.Entry.Row.Issuer, wa.Subject)
	trace := scopeTraceFrom(ctx)
	trace.setClientID(clientID)
	trace.setIdentity(identity)

	grant, err := s.ResolveWorkloadGrant(ctx, identity, requestedScope)
	if err != nil {
		return nil, err
	}
	ttl, err := wagAccessTokenTTL(grant.TTL, wa.ExpiresAt, time.Now())
	if err != nil {
		return nil, err
	}

	issue := IssueRequest{
		TTL:               ttl,
		Identity:          identity,
		IdentityPolicyID:  grant.Policy.ID,
		Scopes:            grant.Scopes,
		GrantType:         domain.GrantTypeJWTBearer,
		DPoPKeyThumbprint: req.DPoPKeyThumbprint,
		ClientID:          clientID,
		// The token is held by whatever runs the workload, which was meant to
		// hold no secret: agent self-service refuses it, as it refuses a
		// federated client assertion's.
		FederatedClientAuth: true,
		CustomClaims:        map[string]any{GrantProfileClaim: WAGGrantProfile},
	}
	bindResourceOnIssue(&issue, req.Resource)

	// No refresh token is issued for this grant (§5.2): IssueCredential
	// mints only the access token.
	accessToken, _, err := s.credentialSvc.IssueCredential(ctx, issue)
	if err != nil {
		return nil, err
	}
	return accessToken, nil
}

// wagRequestedScope is the scope a WAG asks for: its scope claim (§5.1), a
// space-separated string, narrowed by the request's scope parameter when the
// request names one. The parameter may only narrow: a scope the claim does
// not list is invalid_scope. With no scope claim the request's parameter, or
// nothing, is what is asked for, and the identity's ceilings decide (§5.2).
func wagRequestedScope(claims map[string]any, requestScope string) (string, error) {
	var asserted []string
	if raw, present := claims["scope"]; present {
		s, ok := raw.(string)
		if !ok {
			return "", oauthBadRequest(oautherror.InvalidGrant, "assertion scope claim must be a space-separated string")
		}
		asserted = strings.Fields(s)
	}
	requested := strings.Fields(requestScope)
	if len(requested) == 0 || len(asserted) == 0 {
		if len(requested) == 0 {
			return strings.Join(asserted, " "), nil
		}
		return strings.Join(requested, " "), nil
	}
	for _, scope := range requested {
		if !slices.Contains(asserted, scope) {
			return "", oauthBadRequest(oautherror.InvalidScope,
				fmt.Sprintf("scope %q is not in the workload authorization grant's scope claim", scope))
		}
	}
	return strings.Join(requested, " "), nil
}

// wagAccessTokenTTL holds an access token minted from a WAG to the time the
// assertion has left: the AS should not issue tokens that outlive the
// assertion by a significant period (§5.2, RFC 7521 §4.1). ttl is the
// lifetime the workload's policy allows. An assertion with no time left is
// expired, whatever clock skew let it verify.
func wagAccessTokenTTL(ttl int, assertionExp, now time.Time) (int, error) {
	remaining := int(assertionExp.Sub(now) / time.Second)
	if remaining <= 0 {
		return 0, oauthBadRequest(oautherror.InvalidGrant, "assertion has expired")
	}
	if ttl <= 0 || remaining < ttl {
		return remaining, nil
	}
	return ttl, nil
}

// wagRefusal maps a refusal from the shared workload checks, which answer in
// client_credentials' terms (invalid_client, 401), to this grant's: every
// refusal of the assertion is invalid_grant (RFC 7523 §3.1). The generic
// pre-verification refusal becomes this grant's generic one, and a
// server-side failure keeps its status but names no issuer.
func wagRefusal(err error) error {
	var oe *OAuthError
	if !errors.As(err, &oe) {
		return err
	}
	if oe.HTTPStatus >= http.StatusInternalServerError {
		log.Warn().Err(err).Msg("workload authorization grant could not be verified")
		return &OAuthError{Code: oe.Code, Description: wagUnavailable, HTTPStatus: oe.HTTPStatus, err: err}
	}
	description := oe.Description
	if description == unverifiedWorkloadDescription {
		description = wagNotAccepted
	}
	return &OAuthError{Code: oautherror.InvalidGrant, Description: description, HTTPStatus: http.StatusBadRequest, err: err}
}

// wagNickname returns a WAG's nickname claim (§5.1) when it is one first
// contact can take as a display name: a non-empty string of at most
// maxWAGNicknameLength characters. It is display only and is never used to
// decide anything or to identify the agent.
func wagNickname(claims map[string]any) string {
	nickname, _ := claims["nickname"].(string)
	nickname = strings.TrimSpace(nickname)
	if nickname == "" || len([]rune(nickname)) > maxWAGNicknameLength || strings.ContainsFunc(nickname, unicode.IsControl) {
		return ""
	}
	return nickname
}
