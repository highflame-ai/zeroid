package service

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
)

// Shared Signals Framework receiver: an upstream IdP tells ZeroID that a
// person's session is gone, and every chain acting for that person dies with
// it.
//
// WHY THIS EXISTS. ZeroID mints short-lived tokens from a person's ID-JAG or
// ID token, and those tokens keep working until they expire even after the IdP
// has ended the session they came from. An agent chain rooted in a revoked
// Okta session therefore outlives it. Nothing in the OAuth grant flow can fix
// that, because the IdP never speaks to ZeroID again after the assertion: the
// signal has to be pushed.
//
// WHAT IT MAPS TO. Exactly one thing, deliberately: the per-principal
// revocation built for human offboarding. A `session-revoked` event and an
// offboarding are the same operation with different triggers.
//
// WHAT IT IS NOT. This is a receiver, not an OpenID SSF stream-management
// implementation. There is no stream configuration endpoint, no verification
// event, no stream status. A deployer that needs those builds them around this
// and calls Receive with the SET. tests/integration/COMPLIANCE.md records SSF
// and CAEP as Partial for that reason.

const (
	// EventTypeCAEPSessionRevoked is the CAEP event that says a person's
	// session has ended at the IdP.
	EventTypeCAEPSessionRevoked = "https://schemas.openid.net/secevent/caep/event-type/session-revoked"

	// EventTypeRISCAccountDisabled is the RISC event that says the account
	// itself is gone. Treated identically: both mean the person can no longer
	// authenticate, so nothing may keep acting for them.
	EventTypeRISCAccountDisabled = "https://schemas.openid.net/secevent/risc/event-type/account-disabled"

	// setMediaType is the `typ` header RFC 8417 §2.3 requires on a SET. It is
	// checked because it is the one thing that distinguishes a SET from an ID
	// token signed by the same key: without it, an ID token replayed to this
	// endpoint would parse as a SET with no events and be silently accepted.
	setMediaType = "secevent+jwt"

	// ssfReasonSessionRevoked and ssfReasonAccountDisabled are recorded as the
	// revoke_reason, so an audit trail distinguishes a signal-driven
	// revocation from an admin-driven one.
	ssfReasonSessionRevoked  = "idp_session_revoked"
	ssfReasonAccountDisabled = "idp_account_disabled"
)

// SSF receive failures. A caller maps these to HTTP: ErrSSFUntrustedIssuer and
// ErrSSFVerificationFailed are 401, ErrSSFMalformed is 400, and a revocation
// failure is 500 so the transmitter retries.
var (
	ErrSSFUntrustedIssuer    = errors.New("no enabled person issuer row trusts this SET's issuer")
	ErrSSFVerificationFailed = errors.New("SET verification failed for every issuer row")
	ErrSSFMalformed          = errors.New("SET is malformed")
	ErrSSFNoSupportedEvent   = errors.New("SET carries no event this receiver acts on")
)

// principalRevoker is the one thing the receiver does with a verified signal.
// *CredentialService satisfies it.
type principalRevoker interface {
	RevokeAllActiveForPrincipal(ctx context.Context, accountID, principalIss, principalSub, reason string) (int64, error)
}

// SSFReceiver verifies Security Event Tokens and turns them into per-principal
// revocation. Construct with NewSSFReceiver.
type SSFReceiver struct {
	registry *ExternalIssuerRegistry
	rows     issuerRowSource
	revoker  principalRevoker
	// audience is this ZeroID deployment's own issuer. A SET is addressed to
	// the RECEIVER, so this is the audience a transmitter names, and a person
	// issuer row usually lists none of its own: an ID-JAG's audience is
	// already ZeroID's issuer, so rows are created without an audiences list.
	// Without this, AudienceList() is empty and every SET is refused.
	audience string
	// skew matches the external ID-token path, so a SET and an assertion from
	// the same IdP tolerate the same clock drift.
	skew time.Duration
}

// NewSSFReceiver builds a receiver. rows is required: the receiver resolves
// issuer rows itself rather than through ExternalIssuerRegistry.ResolvePerson,
// for the reason documented on Receive.
func NewSSFReceiver(registry *ExternalIssuerRegistry, rows issuerRowSource, revoker principalRevoker, receiverAudience string) *SSFReceiver {
	return &SSFReceiver{
		registry: registry,
		rows:     rows,
		revoker:  revoker,
		audience: receiverAudience,
		skew:     externalIDTokenClockSkew,
	}
}

// SSFResult reports what a SET actually did.
type SSFResult struct {
	// EventType is the event the receiver acted on.
	EventType string
	// Subject is the person the event named.
	Subject PrincipalSubject
	// Accounts lists the accounts the revocation reached, one per issuer row
	// that both trusts this issuer and accepted this SET. Empty with no error
	// means the SET verified for no row's audience, which is not an error: a
	// transmitter may fan one event out to receivers that do not all subscribe.
	Accounts []string
	// CredentialsRevoked totals the credentials revoked across those accounts.
	CredentialsRevoked int64
}

// Receive verifies a Security Event Token and applies it.
//
// ONE SIGNAL REACHES MANY TENANTS, which is why this does not call
// ExternalIssuerRegistry.ResolvePerson. That method refuses when more than one
// row matches, because a grant presents one token for one tenant and an
// ambiguous row is a real error there. A signal is the opposite: when three
// accounts each trust the same Okta issuer, a session-revoked event concerns
// all three, and refusing it as ambiguous would silently leave two tenants'
// chains alive. So the receiver iterates the rows.
//
// VERIFICATION IS PER ROW, not once. Two rows for the same issuer may carry
// different audiences or even different jwks_uri values, so a SET that is
// valid for one need not be valid for another. A row whose audience the SET
// does not name simply does not receive the event. That fails closed per
// tenant rather than letting one tenant's subscription revoke another's
// chains.
func (r *SSFReceiver) Receive(ctx context.Context, setJWT string) (*SSFResult, error) {
	if r == nil || r.rows == nil || r.revoker == nil {
		return nil, fmt.Errorf("%w: receiver is not configured", ErrSSFMalformed)
	}

	// Read `iss` WITHOUT verifying, only to find candidate rows. Nothing is
	// trusted from this parse: the issuer is confirmed by jwt.WithIssuer
	// inside verifySETForRow, against the row's own configured issuer.
	unverified, err := jwt.Parse([]byte(setJWT), jwt.WithVerify(false), jwt.WithValidate(false))
	if err != nil {
		return nil, fmt.Errorf("%w: not a parseable JWT: %w", ErrSSFMalformed, err)
	}

	iss, ok := unverified.Issuer()
	if !ok || iss == "" {
		return nil, fmt.Errorf("%w: no iss claim", ErrSSFMalformed)
	}

	rows, err := r.rows.ListByIssuer(ctx, iss)
	if err != nil {
		return nil, fmt.Errorf("resolve issuer rows for %q: %w", iss, err)
	}

	// CLAIM CONSTRAINTS ARE NOT MATCHED HERE, unlike every grant path, and
	// that is deliberate. A row's constraints select a tenant from a person's
	// OWN claims (a Google row pinned on hd, say). A SET carries event claims,
	// not person claims, so no constraint could match and every row would be
	// skipped. Iterating instead is safe because the revocation is keyed on
	// (issuer, subject): a subject is unique within its issuer, so a person at
	// one tenant is not a principal at another, and revoking them in an
	// account where they hold nothing is a no-op.
	candidates := make([]*domain.ExternalIssuer, 0, len(rows))

	for _, row := range rows {
		// Person rows only. A workload issuer has no sessions to revoke, and
		// accepting its signals would let a CI provider revoke people.
		if row.Kind == domain.IssuerKindPerson && row.Enabled {
			candidates = append(candidates, row)
		}
	}

	if len(candidates) == 0 {
		return nil, fmt.Errorf("%w: %s", ErrSSFUntrustedIssuer, iss)
	}

	result := &SSFResult{}
	verifiedAny := false

	for _, row := range candidates {
		verified, verr := r.verifySETForRow(ctx, setJWT, row)
		if verr != nil {
			// Not fatal on its own: another row may accept it. Logged at debug
			// because a fan-out to a non-subscribing tenant is expected, not a
			// fault.
			log.Debug().Err(verr).
				Str("issuer", iss).
				Str("account_id", row.AccountID).
				Msg("SET did not verify for this issuer row")

			continue
		}

		verifiedAny = true

		eventType, subject, perr := setPrincipal(verified, iss)
		if perr != nil {
			return nil, perr
		}

		result.EventType = eventType
		result.Subject = subject

		reason := ssfReasonSessionRevoked
		if eventType == EventTypeRISCAccountDisabled {
			reason = ssfReasonAccountDisabled
		}

		revoked, rerr := r.revoker.RevokeAllActiveForPrincipal(ctx, row.AccountID, subject.Iss, subject.Sub, reason)
		result.CredentialsRevoked += revoked

		if rerr != nil {
			// Report what was already done alongside the error. The caller
			// must answer the transmitter with a retryable status: the whole
			// operation is idempotent, so a retry re-revokes nothing and
			// completes the accounts this pass missed.
			return result, fmt.Errorf("revoking chains for %q in account %s: %w", subject.Sub, row.AccountID, rerr)
		}

		result.Accounts = append(result.Accounts, row.AccountID)

		log.Info().
			Str("issuer", iss).
			Str("account_id", row.AccountID).
			Str("event_type", eventType).
			Int64("credentials_revoked", revoked).
			Msg("applied an SSF signal")
	}

	if !verifiedAny {
		return nil, fmt.Errorf("%w: %s", ErrSSFVerificationFailed, iss)
	}

	return result, nil
}

// verifySETForRow verifies one SET against one issuer row, applying the RFC
// 8417 profile rather than the ID-token profile.
//
// Three deliberate differences from validateExternalAssertion:
//
//  1. `typ` must be secevent+jwt. It is the only thing distinguishing a SET
//     from an ID token signed by the same key, so without it an ID token
//     replayed here would parse as a SET carrying no events.
//  2. `exp` is NOT required, and not expected. RFC 8417 §4.1 says a SET SHOULD
//     NOT carry one, because a security event is a statement about something
//     that happened, not a credential with a lifetime.
//  3. Freshness comes from `iat` against the row's max_token_age_seconds,
//     since there is no exp to bound replay.
func (r *SSFReceiver) verifySETForRow(ctx context.Context, setJWT string, row *domain.ExternalIssuer) (jwt.Token, error) {
	entry, err := r.registry.EntryForRow(row)
	if err != nil {
		return nil, fmt.Errorf("build issuer entry: %w", err)
	}

	cfg := entry.Config

	// Algorithm allowlist before signature verification, as on the assertion
	// path: defence in depth against alg confusion.
	if err := checkExternalIDTokenAlg(setJWT, cfg.Algorithms); err != nil {
		return nil, fmt.Errorf("disallowed algorithm: %w", err)
	}

	if err := entry.JWKS.EnsureLoaded(ctx); err != nil {
		return nil, fmt.Errorf("load JWKS for %s: %w", cfg.Issuer, err)
	}

	keySet := entry.JWKS.KeySet()
	if keySet == nil || keySet.Len() == 0 {
		return nil, fmt.Errorf("JWKS for issuer %s is empty", cfg.Issuer)
	}

	parse := func() (jwt.Token, error) {
		return jwt.Parse([]byte(setJWT),
			jwt.WithKeySet(keySet, jws.WithInferAlgorithmFromKey(true)),
			jwt.WithValidate(true),
			jwt.WithIssuer(cfg.Issuer),
			jwt.WithAcceptableSkew(r.skew),
		)
	}

	verified, err := parse()
	if err != nil {
		// Unknown kid: refresh once and retry, so upstream key rotation does
		// not need a restart. Same policy as the assertion path.
		if kid := extractJWSKeyID(setJWT); kid != "" && entry.JWKS.RefreshIfMissing(ctx, kid) {
			keySet = entry.JWKS.KeySet()
			verified, err = parse()
		}

		if err != nil {
			return nil, fmt.Errorf("signature or claims invalid: %w", err)
		}
	}

	if err := requireSETMediaType(setJWT); err != nil {
		return nil, err
	}

	// aud must name this deployment, or one of the row's own audiences.
	// Checked here rather than with jwt.WithAudience, which accepts only one
	// value. The receiver's own issuer is always acceptable: a SET is
	// addressed to the receiver, and person rows are created without an
	// audiences list.
	aud, _ := verified.Audience()

	accepted := cfg.AudienceList()
	if r.audience != "" {
		accepted = append(slices.Clone(accepted), r.audience)
	}

	if !slices.ContainsFunc(accepted, func(a string) bool { return slices.Contains(aud, a) }) {
		return nil, errors.New("aud names neither this deployment nor an audience this issuer row is trusted for")
	}

	iat, ok := verified.IssuedAt()
	if !ok || iat.IsZero() {
		return nil, fmt.Errorf("%w: no iat claim; a SET carries no exp, so iat is the only freshness bound", ErrSSFMalformed)
	}

	maxAge := time.Duration(row.MaxTokenAgeSeconds) * time.Second
	if maxAge > 0 && time.Since(iat) > maxAge+r.skew {
		return nil, fmt.Errorf("SET is older than the issuer's max_token_age_seconds (%s)", maxAge)
	}

	if jti, ok := verified.JwtID(); !ok || jti == "" {
		return nil, fmt.Errorf("%w: no jti claim (RFC 8417 §2.2 requires one)", ErrSSFMalformed)
	}

	return verified, nil
}

// requireSETMediaType enforces the RFC 8417 §2.3 `typ` header. It reads the
// header with decodeJWTHeader rather than jws.Parse, for the reason that
// helper documents: it stays independent of the jwx major version.
func requireSETMediaType(setJWT string) error {
	header, ok := decodeJWTHeader(setJWT)
	if !ok {
		return fmt.Errorf("%w: unreadable JWS header", ErrSSFMalformed)
	}

	// RFC 8417 allows the media type with or without the application/ prefix.
	if header.Typ != setMediaType && header.Typ != "application/"+setMediaType {
		return fmt.Errorf("%w: typ is %q, not %q; an ID token is not a SET", ErrSSFMalformed, header.Typ, setMediaType)
	}

	return nil
}

// setPrincipal pulls the acted-on event and its subject out of a verified SET.
//
// THE SECURITY RULE HERE is the same one subject_identifier.go states for the
// inbound assertion path: an `iss_sub` subject carries its own `iss`, chosen
// by whoever signed the SET. Left unchecked, one trusted IdP could revoke
// people in ANOTHER trusted IdP's namespace — exactly the collision the issuer
// exists to prevent, and far more damaging here than on a grant, because the
// attacker's payoff is denying service to every chain of every person at a
// competitor's IdP. So sub_id.iss MUST equal the verified SET issuer.
func setPrincipal(verified jwt.Token, verifiedIss string) (string, PrincipalSubject, error) {
	claims := tokenClaimsAsMap(verified)

	events, _ := claims["events"].(map[string]any)
	if len(events) == 0 {
		return "", PrincipalSubject{}, fmt.Errorf("%w: no events claim", ErrSSFMalformed)
	}

	// Deterministic order, so a SET carrying both events always resolves the
	// same way rather than depending on map iteration.
	for _, eventType := range []string{EventTypeCAEPSessionRevoked, EventTypeRISCAccountDisabled} {
		payload, ok := events[eventType]
		if !ok {
			continue
		}

		subject, err := subjectFromEvent(payload, verified, verifiedIss)
		if err != nil {
			return "", PrincipalSubject{}, err
		}

		return eventType, subject, nil
	}

	return "", PrincipalSubject{}, fmt.Errorf("%w: carries %d event(s), none of them session-revoked or account-disabled",
		ErrSSFNoSupportedEvent, len(events))
}

// subjectFromEvent reads the subject from the event payload, falling back to
// the SET's top-level sub_id. Both placements are in use: CAEP puts it in the
// event, and RFC 8417 allows a SET-level sub_id for a single-subject SET.
func subjectFromEvent(payload any, verified jwt.Token, verifiedIss string) (PrincipalSubject, error) {
	if m, ok := payload.(map[string]any); ok {
		if raw, ok := m["subject"]; ok {
			return issSubFrom(raw, verifiedIss)
		}
	}

	if subID, ok := tokenClaimsAsMap(verified)["sub_id"].(map[string]any); ok && len(subID) > 0 {
		return issSubFrom(subID, verifiedIss)
	}

	return PrincipalSubject{}, fmt.Errorf("%w: event names no subject and the SET has no sub_id", ErrSSFMalformed)
}

// issSubFrom reads an RFC 9493 iss_sub subject identifier and enforces that it
// belongs to the issuer that signed the SET.
//
// Only iss_sub is accepted. An `email` or `opaque` subject would have to be
// resolved to a principal, and the resolution would be a guess: the principal
// recorded on a credential is whatever the deployer's claim mapping produced,
// which need not be an email at all. Guessing wrong here revokes the wrong
// person's chains, so the receiver refuses rather than resolving.
func issSubFrom(raw any, verifiedIss string) (PrincipalSubject, error) {
	m, ok := raw.(map[string]any)
	if !ok {
		return PrincipalSubject{}, fmt.Errorf("%w: subject is not an object", ErrSSFMalformed)
	}

	format, _ := m["format"].(string)
	if format != "iss_sub" {
		return PrincipalSubject{}, fmt.Errorf(
			"%w: subject format is %q; only iss_sub is accepted, because resolving an email or opaque id to a principal would be a guess that revokes the wrong person when wrong",
			ErrSSFMalformed, format)
	}

	subIss, _ := m["iss"].(string)
	sub, _ := m["sub"].(string)

	if subIss == "" || sub == "" {
		return PrincipalSubject{}, fmt.Errorf("%w: iss_sub subject is missing iss or sub", ErrSSFMalformed)
	}

	if subIss != verifiedIss {
		return PrincipalSubject{}, fmt.Errorf(
			"%w: subject names issuer %q but the SET was signed by %q; an IdP may not revoke another IdP's people",
			ErrSSFMalformed, subIss, verifiedIss)
	}

	return PrincipalSubject{Format: "iss_sub", Iss: subIss, Sub: sub}, nil
}
