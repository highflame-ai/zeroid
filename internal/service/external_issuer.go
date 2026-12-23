package service

import (
	"context"
	"crypto"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/attestation"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// MaxExternalIssuersPerAccount caps an account's trusted issuers.
const MaxExternalIssuersPerAccount = 20

// maxJWKSProbeBytes bounds a JWKS probe's response body.
const maxJWKSProbeBytes = 1 << 20

// IssuerStore says where trusted issuers come from: static configuration
// (standalone) or account rows.
type IssuerStore string

const (
	IssuerStoreConfig IssuerStore = "config"
	IssuerStoreDB     IssuerStore = "db"
)

// IssuerAPIError is a refused admin request on issuers or bindings. Status
// is the HTTP status; Code is the stable reason in docs/external-issuers.md.
type IssuerAPIError struct {
	Status  int
	Code    string
	Message string
}

func (e *IssuerAPIError) Error() string { return e.Message }

func issuerErr(status int, code, msg string) error {
	return &IssuerAPIError{Status: status, Code: code, Message: msg}
}

var (
	errIssuerNotFound  = issuerErr(http.StatusNotFound, "not_found", "external issuer not found")
	errBindingNotFound = issuerErr(http.StatusNotFound, "not_found", "binding not found")
	// Deliberately generic: it never says which account holds the issuer.
	errIssuerAlreadyTrusted = issuerErr(http.StatusConflict, "issuer_already_trusted",
		"this issuer is already trusted and cannot be added again")
	errIssuerChanged = issuerErr(http.StatusConflict, "issuer_changed",
		"the issuer changed since it was read (if_updated_at); read it again")
)

// JWKSCheck is the result of probing an issuer's JWKS. It never carries an
// upstream response body.
type JWKSCheck struct {
	// JWKSURI is the key set the issuer's discovery document names.
	JWKSURI   string    `json:"jwks_uri,omitempty"`
	Reachable bool      `json:"reachable"`
	KeyCount  int       `json:"key_count"`
	KIDs      []string  `json:"kids"`
	Error     string    `json:"error,omitempty"`
	CheckedAt time.Time `json:"checked_at"`
}

// ExternalIssuerServiceConfig is the deployment's federation settings.
type ExternalIssuerServiceConfig struct {
	Store IssuerStore
	// SelfIssuer is ZeroID's own issuer, which no row may trust.
	SelfIssuer string
	// ServerAliases are other issuers that name this server: the AAuth Agent
	// Provider's, when it has its own host. No row may accept one.
	ServerAliases []string
	// SharedIssuers may appear in several accounts, each pinned on its claim.
	SharedIssuers []domain.SharedIssuer
	// AllowPrivateEndpoints admits private addresses and http URLs.
	AllowPrivateEndpoints bool
	// StaticIssuers are listed read-only in config mode.
	StaticIssuers []domain.ExternalIssuerConfig
	// HTTPClient fetches JWKS for probes. Nil means the SSRF-guarded client.
	HTTPClient *http.Client
	// Registry is the database-mode registry the person grants verify
	// against. VerifyIDToken uses its JWKS clients, so the ownership proof
	// verifies with the same keys a grant would; nil refuses that route.
	Registry *ExternalIssuerRegistry
	// CredentialPolicies reads the credential policy an adopt row's
	// first-contact mapping names (*postgres.CredentialPolicyRepository);
	// nil refuses a write that names one.
	CredentialPolicies IssuerPolicyReader
	// IdentityForShare reads a binding's identity in the binding's
	// transaction and holds a share lock on it until the transaction ends
	// (*postgres.IdentityRepository.GetByIDInAccountForShare), so the OAuth
	// client the binding creates or links copies the key the identity has
	// when it commits. Nil uses the identity as read before the transaction.
	IdentityForShare func(ctx context.Context, id, accountID string) (*domain.Identity, error)
	// WorkloadAssertions verifies and spends a platform token proof the way
	// a federated sign-in does (*OAuthService), so both share one
	// single-use store. Nil refuses platform_token mode.
	WorkloadAssertions WorkloadAssertionVerifier
}

// WorkloadAssertionVerifier is what a platform token proof needs from the
// federated sign-in path; *OAuthService.
type WorkloadAssertionVerifier interface {
	VerifyWorkloadAssertion(ctx context.Context, assertion string, entry *ExternalIssuerEntry,
		field string, afterAudience func(sub string) error, extraAudiences ...string) (*WorkloadAssertion, error)
	SpendSingleUse(ctx context.Context, key string, expiresAt time.Time) error
}

// IssuerPolicyReader reads the credential policy an issuer row's first-contact
// mapping names, in the row's account and first_contact_project_id;
// *postgres.CredentialPolicyRepository. sql.ErrNoRows (wrapped) when there is
// none. GetByIDForShare runs in the row write's transaction and holds a share
// lock on the policy until it ends, so a concurrent delete of the policy
// either sees the row's reference or commits first and is seen.
type IssuerPolicyReader interface {
	GetByID(ctx context.Context, id, accountID, projectID string) (*domain.CredentialPolicy, error)
	GetByIDForShare(ctx context.Context, id, accountID, projectID string) (*domain.CredentialPolicy, error)
}

// ExternalIssuerService manages trusted issuers and bindings for the admin
// API.
type ExternalIssuerService struct {
	repo           *postgres.ExternalIssuerRepository
	identityLookup linkedIdentityLookup
	oauthClientSvc *OAuthClientService
	cfg            ExternalIssuerServiceConfig
	httpClient     *http.Client
}

// NewExternalIssuerService builds the service.
func NewExternalIssuerService(repo *postgres.ExternalIssuerRepository, identityLookup linkedIdentityLookup,
	oauthClientSvc *OAuthClientService, cfg ExternalIssuerServiceConfig,
) *ExternalIssuerService {
	if cfg.Store == "" {
		cfg.Store = IssuerStoreConfig
	}
	if cfg.SharedIssuers == nil {
		cfg.SharedIssuers = domain.DefaultSharedIssuers
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = attestation.NewSSRFGuardedHTTPClient(cfg.AllowPrivateEndpoints)
	}
	return &ExternalIssuerService{repo: repo, identityLookup: identityLookup, oauthClientSvc: oauthClientSvc, cfg: cfg, httpClient: hc}
}

// Store reports where this deployment reads issuers from.
func (s *ExternalIssuerService) Store() IssuerStore { return s.cfg.Store }

// sharedPin returns iss's pinning claim for a row of kind, or "" for a
// customer-unique issuer.
func (s *ExternalIssuerService) sharedPin(iss string, kind domain.IssuerKind) string {
	pin, _ := domain.SharedPin(s.cfg.SharedIssuers, iss, kind)
	return pin
}

func (s *ExternalIssuerService) requireDB() error {
	if s.cfg.Store != IssuerStoreDB {
		return issuerErr(http.StatusConflict, "issuer_store_config",
			"this deployment reads trusted issuers from static configuration (federation.issuer_store=config); rows cannot be written")
	}
	return nil
}

// IssuerInput is a create request. Preset fills IdP-fixed fields first.
type IssuerInput struct {
	Preset           string
	Kind             domain.IssuerKind
	Issuer           string
	DisplayName      string
	Audiences        []string
	Algorithms       []string
	ClaimMapping     map[string]string
	PropagateClaims  []string
	ClaimConstraints map[string][]string
	MaxTokenAge      int
	JWKSCacheTTL     int
	TrustEmail       bool
	// AcceptedAudience is a workload row's one further accepted aud. Empty
	// accepts none.
	AcceptedAudience string
	Source           domain.IssuerSource
	SourceRef        string
	Enabled          *bool
	// FirstContact and its mapping. Empty FirstContact is off. The credential
	// policy is for adopt only.
	FirstContact                   domain.FirstContactMode
	FirstContactProjectID          string
	FirstContactOwnerUserID        string
	FirstContactCredentialPolicyID string
}

// IssuerPatch is an update. Nil fields are unchanged; issuer, kind, source,
// account and jwks_uri (re-derived by Refresh) never change.
type IssuerPatch struct {
	DisplayName      *string
	Audiences        *[]string
	Algorithms       *[]string
	ClaimMapping     *map[string]string
	PropagateClaims  *[]string
	ClaimConstraints *map[string][]string
	MaxTokenAge      *int
	JWKSCacheTTL     *int
	TrustEmail       *bool
	// AcceptedAudience replaces the row's accepted audience. An empty string
	// clears it.
	AcceptedAudience *string
	Enabled          *bool
	// FirstContact and its mapping. An empty string clears a mapping field.
	// Setting FirstContact to anything but adopt also clears the credential
	// policy, which applies to adopt only.
	FirstContact                   *domain.FirstContactMode
	FirstContactProjectID          *string
	FirstContactOwnerUserID        *string
	FirstContactCredentialPolicyID *string
	// IfUpdatedAt, when set, applies the patch only if the row's updated_at
	// still equals it (409 issuer_changed otherwise). A deployer that checked
	// the row before enabling it (a workload row's proof of control) enables
	// exactly the row it checked, not one changed in between.
	IfUpdatedAt *time.Time
}

// Create adds a trusted issuer to accountID. The JWKS must be reachable and
// non-empty. Uniqueness is checked under a per-issuer lock.
func (s *ExternalIssuerService) Create(ctx context.Context, accountID, actor string, in IssuerInput) (*domain.ExternalIssuer, *JWKSCheck, error) {
	if err := s.requireDB(); err != nil {
		return nil, nil, err
	}
	row := &domain.ExternalIssuer{
		AccountID:           accountID,
		Issuer:              in.Issuer,
		Kind:                in.Kind,
		DisplayName:         in.DisplayName,
		Audiences:           slices.Clone(in.Audiences),
		Algorithms:          slices.Clone(in.Algorithms),
		ClaimMapping:        cloneStringMap(in.ClaimMapping),
		PropagateClaims:     slices.Clone(in.PropagateClaims),
		ClaimConstraints:    cloneConstraints(in.ClaimConstraints),
		MaxTokenAgeSeconds:  in.MaxTokenAge,
		JWKSCacheTTLSeconds: in.JWKSCacheTTL,
		TrustEmail:          in.TrustEmail,
		AcceptedAudience:    in.AcceptedAudience,
		Source:              in.Source,
		SourceRef:           in.SourceRef,
		Enabled:             in.Enabled == nil || *in.Enabled,
		// Stored whether or not the row is enabled; it acts only once the
		// row is.
		FirstContact:                   in.FirstContact,
		FirstContactProjectID:          in.FirstContactProjectID,
		FirstContactOwnerUserID:        in.FirstContactOwnerUserID,
		FirstContactCredentialPolicyID: in.FirstContactCredentialPolicyID,
		CreatedBy:                      actor,
		UpdatedBy:                      actor,
	}
	if err := domain.ApplyIssuerPreset(row, in.Preset); err != nil {
		return nil, nil, validationToAPIError(err)
	}
	row.Normalize()
	row.MarkHeld(time.Now())
	stampFirstContact(row, nil, actor)
	stampAcceptedAudience(row, nil, actor)
	// Trusting ZeroID's own issuer would let its tokens (or ID-JAGs it might
	// be tricked into signing) federate back in as an external person.
	if s.cfg.SelfIssuer != "" && domain.CanonicalIssuer(row.Issuer) == domain.CanonicalIssuer(s.cfg.SelfIssuer) {
		return nil, nil, issuerErr(http.StatusUnprocessableEntity, "issuer_is_self",
			"this is ZeroID's own issuer; it cannot be trusted as an external issuer")
	}
	pin := s.sharedPin(row.Issuer, row.Kind)
	if err := row.Validate(s.issuerValidation(pin, true)); err != nil {
		return nil, nil, validationToAPIError(err)
	}
	// Answered before anything is fetched; the transaction below reads the
	// policy again, locked.
	if err := s.checkFirstContactPolicy(ctx, row, nil, false); err != nil {
		return nil, nil, err
	}
	row.ConstraintsKey = row.UniquenessKey(pin)

	// A conflict is answered before anything is fetched; the transaction
	// below re-checks under the lock.
	existing, err := s.repo.ListByCanonicalIssuer(ctx, domain.CanonicalIssuer(row.Issuer))
	if err != nil {
		return nil, nil, err
	}
	if uniquenessConflict(existing, row, pin) {
		warnWorkloadIssuerConflict(row, accountID, actor)
		return nil, nil, errIssuerAlreadyTrusted
	}

	// The keys come from the issuer's own discovery document, never from the
	// caller: a caller-chosen key set would let an admin sign tokens for any
	// person their IdP's issuer names.
	doc, err := s.discover(ctx, row.Issuer, row.Kind)
	if err != nil {
		return nil, nil, err
	}
	row.JWKSURI = doc.JWKSURI
	check, err := s.requireJWKS(ctx, row.JWKSURI, row.Kind)
	if err != nil {
		return nil, check, err
	}

	err = s.inTx(ctx, actor, func(ctx context.Context) error {
		if err := s.repo.LockAccount(ctx, accountID); err != nil {
			return err
		}
		if err := s.repo.LockIssuer(ctx, domain.CanonicalIssuer(row.Issuer)); err != nil {
			return err
		}
		existing, err := s.repo.ListByCanonicalIssuer(ctx, domain.CanonicalIssuer(row.Issuer))
		if err != nil {
			return err
		}
		if conflict := uniquenessConflict(existing, row, pin); conflict {
			warnWorkloadIssuerConflict(row, accountID, actor)
			return errIssuerAlreadyTrusted
		}
		n, err := s.repo.CountByAccount(ctx, accountID)
		if err != nil {
			return err
		}
		if n >= MaxExternalIssuersPerAccount {
			return issuerErr(http.StatusConflict, "issuer_limit_reached",
				fmt.Sprintf("an account may trust at most %d issuers", MaxExternalIssuersPerAccount))
		}
		if err := s.checkFirstContactPolicy(ctx, row, nil, true); err != nil {
			return err
		}
		if err := s.repo.Insert(ctx, row); err != nil {
			if isDuplicateKeyError(err) {
				return errIssuerAlreadyTrusted
			}
			return err
		}
		return nil
	})
	if err != nil {
		return nil, check, err
	}
	log.Info().Str("account_id", accountID).Str("issuer", row.Issuer).Str("kind", string(row.Kind)).
		Str("id", row.ID).Str("actor", actor).Msg("external issuer trusted")
	return row, check, nil
}

// warnWorkloadIssuerConflict logs a refused workload issuer: the first
// account to enable an issuer holds it, so a 409 here can be a rightful
// customer blocked by another account's enabled row, which an operator
// resolves. The other account is not named; operators find it by issuer.
func warnWorkloadIssuerConflict(row *domain.ExternalIssuer, accountID, actor string) {
	if row.Kind != domain.IssuerKindWorkload {
		return
	}
	log.Warn().Str("account_id", accountID).Str("issuer", row.Issuer).Str("actor", actor).
		Str("reason", "issuer_already_trusted").Msg("workload issuer refused: already trusted by an account")
}

// uniquenessConflict applies the one-source rule to a candidate row against the
// rows already stored for its issuer, compared canonically (other than itself).
// pin is the shared-issuer list's pinning claim, "" for a customer-unique
// issuer.
//
//   - A customer-unique issuer belongs to one account at most, whatever the
//     constraints, and has at most one row per kind.
//   - A shared issuer may repeat, in any account, but two rows of one kind
//     must never both match a token: their pinning-claim values must not
//     intersect. The token's pinning claim must be a single string, so
//     disjoint values cannot both match; other constraints only narrow a
//     row and play no part here.
//
// Only a row that is or has been enabled holds an issuer (see
// domain.ExternalIssuer.Holds). A row never enabled matches no
// token and conflicts with nothing, and enabling it is checked against the
// rows that hold. An account that writes a row naming someone else's issuer
// or service account, and cannot prove control of it, leaves it disabled and
// blocks no one; a deployer creates rows disabled and enables them once
// control is proven. A row that has been enabled keeps its issuer while
// disabled, so disabling it during an incident hands it to no one.
func uniquenessConflict(existing []*domain.ExternalIssuer, row *domain.ExternalIssuer, pin string) bool {
	if !row.Holds() {
		return false
	}
	if row.Kind == domain.IssuerKindAAuthAgentProvider {
		return agentProviderConflict(existing, row)
	}
	for _, e := range existing {
		if e.ID == row.ID || !e.Holds() {
			continue
		}
		if pin == "" && e.AccountID != row.AccountID {
			return true
		}
		if e.Kind != row.Kind {
			continue
		}
		if pin == "" || slices.ContainsFunc(e.ClaimConstraints[pin], func(v string) bool {
			return slices.Contains(row.ClaimConstraints[pin], v)
		}) {
			return true
		}
	}
	return false
}

// agentProviderConflict is the one-source rule for an AAuth Agent Provider.
// Several accounts may trust one, a row each, while none of their rows has
// first contact on: an agent's tenant is then the one whose binding names
// its agent identifier, and an enabled binding names it in one account at
// most (agentProviderBindingConflict). A row with first contact on registers
// or adopts the provider's unknown agents into its own account, so it holds
// the issuer alone, as a customer-unique issuer is held. Rows of other kinds
// in other accounts conflict as for any customer-unique issuer.
func agentProviderConflict(existing []*domain.ExternalIssuer, row *domain.ExternalIssuer) bool {
	for _, e := range existing {
		if e.ID == row.ID || !e.Holds() {
			continue
		}
		switch {
		case e.Kind != domain.IssuerKindAAuthAgentProvider:
			if e.AccountID != row.AccountID {
				return true
			}
		case e.AccountID == row.AccountID, row.FirstContact.On(), e.FirstContact.On():
			return true
		}
	}
	return false
}

// agentProviderBindingConflict refuses an enabled binding of an AAuth Agent
// Provider's agent identifier when another account's row on the same
// provider already has one: an agent belongs to one tenant. Run in the
// binding's transaction, under the issuer's lock.
func (s *ExternalIssuerService) agentProviderBindingConflict(ctx context.Context, row *domain.ExternalIssuer, subjectKey string) error {
	canonical := domain.CanonicalIssuer(row.Issuer)
	if err := s.repo.LockIssuer(ctx, canonical); err != nil {
		return err
	}
	held, err := s.repo.AgentProviderBindingHeldElsewhere(ctx, canonical, subjectKey, row.AccountID)
	if err != nil {
		return err
	}
	if held {
		return issuerErr(http.StatusConflict, "binding_held_elsewhere",
			"another account's binding already maps this agent: an agent belongs to one tenant")
	}
	return nil
}

// List returns accountID's issuers. In config mode it returns the static
// entries the account may use, read-only.
func (s *ExternalIssuerService) List(ctx context.Context, accountID string) ([]*domain.ExternalIssuer, error) {
	if s.cfg.Store != IssuerStoreDB {
		var out []*domain.ExternalIssuer
		for _, c := range s.cfg.StaticIssuers {
			if !c.AccountAllowed(accountID) {
				continue
			}
			out = append(out, staticIssuerView(c, accountID))
		}
		return out, nil
	}
	return s.repo.List(ctx, accountID)
}

func staticIssuerView(c domain.ExternalIssuerConfig, accountID string) *domain.ExternalIssuer {
	return &domain.ExternalIssuer{
		AccountID:           accountID,
		Issuer:              c.Issuer,
		Kind:                c.EffectiveKind(),
		JWKSURI:             c.JWKSURI,
		Audiences:           c.AudienceList(),
		Algorithms:          slices.Clone(c.Algorithms),
		ClaimMapping:        cloneStringMap(c.ClaimMapping),
		PropagateClaims:     slices.Clone(c.PropagateClaims),
		ClaimConstraints:    map[string][]string{},
		MaxTokenAgeSeconds:  int(c.MaxTokenAge / time.Second),
		JWKSCacheTTLSeconds: int(c.JWKSCacheTTL / time.Second),
		TrustEmail:          c.TrustEmail,
		Source:              domain.IssuerSourceConfig,
		Enabled:             true,
		// First contact registers through bindings on rows; a static entry
		// has neither.
		FirstContact: domain.FirstContactOff,
	}
}

// Get returns one of accountID's issuers; another account's row is not found.
func (s *ExternalIssuerService) Get(ctx context.Context, accountID, id string) (*domain.ExternalIssuer, error) {
	if err := s.requireDB(); err != nil {
		return nil, err
	}
	if !validUUID(id) {
		return nil, errIssuerNotFound
	}
	row, err := s.repo.Get(ctx, id, accountID)
	if err != nil {
		return nil, notFoundOr(err, errIssuerNotFound)
	}
	return row, nil
}

// Update changes an issuer's mutable fields. A new jwks_uri is probed first.
func (s *ExternalIssuerService) Update(ctx context.Context, accountID, id, actor string, p IssuerPatch) (*domain.ExternalIssuer, *JWKSCheck, error) {
	if err := s.requireDB(); err != nil {
		return nil, nil, err
	}
	if !validUUID(id) {
		return nil, nil, errIssuerNotFound
	}
	var (
		row   *domain.ExternalIssuer
		check *JWKSCheck
	)
	current, err := s.repo.Get(ctx, id, accountID)
	if err != nil {
		return nil, nil, notFoundOr(err, errIssuerNotFound)
	}
	// The claims that say who a person is never change after create:
	// remapping the user key, or the email linking trusts, to a claim an IdP
	// user can set would let them take over existing links (nOAuth).
	if p.ClaimMapping != nil {
		for _, k := range domain.IdentityMappingKeys {
			if (*p.ClaimMapping)[k] != current.ClaimMapping[k] {
				return nil, nil, issuerErr(http.StatusUnprocessableEntity, "claim_mapping_immutable",
					"claim_mapping.user_id, email and email_verified are fixed when the issuer is created; delete and re-create it to change them")
			}
		}
	}
	err = s.inTx(ctx, actor, func(ctx context.Context) error {
		if err := s.repo.LockIssuer(ctx, domain.CanonicalIssuer(current.Issuer)); err != nil {
			return err
		}
		r, err := s.repo.Get(ctx, id, accountID)
		if err != nil {
			return notFoundOr(err, errIssuerNotFound)
		}
		// Under the issuer lock every writer of the row takes, so the check
		// and the write are one step.
		if p.IfUpdatedAt != nil && !r.UpdatedAt.Equal(*p.IfUpdatedAt) {
			return errIssuerChanged
		}
		before := *r
		applyIssuerPatch(r, p)
		r.UpdatedBy = actor
		r.Normalize()
		r.MarkHeld(time.Now())
		stampFirstContact(r, &before, actor)
		stampAcceptedAudience(r, &before, actor)
		// A rename, a disable or a first-contact change touches nothing
		// uniqueness or the token checks decide on. Skipping both keeps such
		// rows manageable when the deployment's rules moved under them (an
		// issuer dropped from the shared list leaves rows in several
		// accounts); the first-contact fields are still checked on their own.
		full := !p.onlyNameFirstContactOrDisable()
		pin := s.sharedPin(r.Issuer, r.Kind)
		if full {
			if err := r.Validate(s.issuerValidation(pin, false)); err != nil {
				return validationToAPIError(err)
			}
			r.ConstraintsKey = r.UniquenessKey(pin)
		} else {
			if r.DisplayName = strings.TrimSpace(r.DisplayName); len(r.DisplayName) > 255 {
				return issuerErr(http.StatusBadRequest, "invalid_request", "display_name is at most 255 characters")
			}
			if err := r.ValidateFirstContact(); err != nil {
				return validationToAPIError(err)
			}
		}
		// Turning first contact on decides who holds a shared Agent
		// Provider: checked however small the patch.
		if full || r.Kind == domain.IssuerKindAAuthAgentProvider {
			existing, err := s.repo.ListByCanonicalIssuer(ctx, domain.CanonicalIssuer(r.Issuer))
			if err != nil {
				return err
			}
			if uniquenessConflict(existing, r, pin) {
				return errIssuerAlreadyTrusted
			}
		}
		if err := s.checkFirstContactPolicy(ctx, r, &before, true); err != nil {
			return err
		}
		if err := s.repo.Update(ctx, r); err != nil {
			if isDuplicateKeyError(err) {
				return errIssuerAlreadyTrusted
			}
			return notFoundOr(err, errIssuerNotFound)
		}
		row = r
		return nil
	})
	if err != nil {
		return nil, check, err
	}
	return row, check, nil
}

// issuerValidation is what row validation needs from this deployment, so
// Create and Update can never pass it differently.
func (s *ExternalIssuerService) issuerValidation(pin string, jwksURIPending bool) domain.IssuerValidation {
	return domain.IssuerValidation{AllowHTTP: s.cfg.AllowPrivateEndpoints, PinClaim: pin, JWKSURIPending: jwksURIPending, SelfIssuers: append([]string{s.cfg.SelfIssuer}, s.cfg.ServerAliases...)}
}

// onlyNameFirstContactOrDisable reports whether p changes nothing but
// display_name and the first-contact settings and, at most, disables the
// row. An enable is re-checked: re-enabling a row stranded in conflict would
// make grants for both accounts ambiguous. So is setting an accepted_audience:
// it widens what the row trusts. Clearing one only narrows it, like a
// disable, so it is never refused on a row the deployment's rules moved under.
func (p IssuerPatch) onlyNameFirstContactOrDisable() bool {
	return p.Audiences == nil && p.Algorithms == nil && p.ClaimMapping == nil && p.PropagateClaims == nil &&
		p.ClaimConstraints == nil && p.MaxTokenAge == nil && p.JWKSCacheTTL == nil && p.TrustEmail == nil &&
		(p.AcceptedAudience == nil || *p.AcceptedAudience == "") && (p.Enabled == nil || !*p.Enabled)
}

// stampAcceptedAudience names actor as the last to change r's accepted
// audience, when the write changes it from before (a new row is compared with
// none, before == nil). Accepting a platform's own audience widens what the
// row trusts, so who did it is kept on the row as well as in the audit log.
func stampAcceptedAudience(r, before *domain.ExternalIssuer, actor string) {
	prev := ""
	if before != nil {
		prev = before.AcceptedAudience
	}
	if r.AcceptedAudience == prev {
		return
	}
	now := time.Now().UTC()
	r.AcceptedAudienceUpdatedBy = actor
	r.AcceptedAudienceUpdatedAt = &now
}

// stampFirstContact names actor as the last to change r's first-contact mode
// or mapping (project, owner, credential policy), when the write changes any
// of them from before (a new row is compared with the defaults, before ==
// nil). A standing adoption records who that was on every identity it
// activates.
func stampFirstContact(r, before *domain.ExternalIssuer, actor string) {
	mode, project, owner, policy := domain.FirstContactOff, "", "", ""
	if before != nil {
		mode, project, owner, policy = before.FirstContact, before.FirstContactProjectID, before.FirstContactOwnerUserID,
			before.FirstContactCredentialPolicyID
	}
	if r.FirstContact == mode && r.FirstContactProjectID == project && r.FirstContactOwnerUserID == owner &&
		r.FirstContactCredentialPolicyID == policy {
		return
	}
	now := time.Now().UTC()
	r.FirstContactUpdatedBy = actor
	r.FirstContactUpdatedAt = &now
}

// checkFirstContactPolicy refuses (400 first_contact_policy_invalid) a write
// that leaves r naming a first-contact credential policy that does not exist
// in r's account and first_contact_project_id, or cannot be assigned there
// (firstContactPolicyProblem). The policy is read only when the write names
// it or moves the row to another project (before is nil on create): a stored
// policy that became unusable since then fails closed when an agent is
// adopted, and must not stop the row from being renamed or disabled. With
// forShare, in the write's transaction, the policy is read with a share lock
// (IssuerPolicyReader).
func (s *ExternalIssuerService) checkFirstContactPolicy(ctx context.Context, r, before *domain.ExternalIssuer, forShare bool) error {
	id := r.FirstContactCredentialPolicyID
	if id == "" {
		return nil
	}
	if before != nil && before.FirstContactCredentialPolicyID == id && before.FirstContactProjectID == r.FirstContactProjectID {
		return nil
	}
	if s.cfg.CredentialPolicies == nil {
		return errors.New("no credential policy store to check first_contact_credential_policy_id against")
	}
	refuse := func(format string, args ...any) error {
		return issuerErr(http.StatusBadRequest, "first_contact_policy_invalid",
			"first_contact_credential_policy_id "+fmt.Sprintf(format, args...))
	}
	missing := refuse("%q names no credential policy in first_contact_project_id %q (a credential policy belongs to one project)",
		id, r.FirstContactProjectID)
	if !validUUID(id) {
		return missing
	}
	read := s.cfg.CredentialPolicies.GetByID
	if forShare {
		read = s.cfg.CredentialPolicies.GetByIDForShare
	}
	policy, err := read(ctx, id, r.AccountID, r.FirstContactProjectID)
	if errors.Is(err, sql.ErrNoRows) {
		return missing
	}
	if err != nil {
		return err
	}
	if problem := firstContactPolicyProblem(policy); problem != "" {
		return refuse("names credential policy %q, which %s", policy.Name, problem)
	}
	return nil
}

func applyIssuerPatch(r *domain.ExternalIssuer, p IssuerPatch) {
	if p.DisplayName != nil {
		r.DisplayName = *p.DisplayName
	}
	if p.Audiences != nil {
		r.Audiences = slices.Clone(*p.Audiences)
	}
	if p.Algorithms != nil {
		r.Algorithms = slices.Clone(*p.Algorithms)
	}
	if p.ClaimMapping != nil {
		r.ClaimMapping = cloneStringMap(*p.ClaimMapping)
	}
	if p.PropagateClaims != nil {
		r.PropagateClaims = slices.Clone(*p.PropagateClaims)
	}
	if p.ClaimConstraints != nil {
		r.ClaimConstraints = cloneConstraints(*p.ClaimConstraints)
	}
	if p.MaxTokenAge != nil {
		r.MaxTokenAgeSeconds = *p.MaxTokenAge
	}
	if p.JWKSCacheTTL != nil {
		r.JWKSCacheTTLSeconds = *p.JWKSCacheTTL
	}
	if p.TrustEmail != nil {
		r.TrustEmail = *p.TrustEmail
	}
	if p.AcceptedAudience != nil {
		r.AcceptedAudience = *p.AcceptedAudience
	}
	if p.Enabled != nil {
		r.Enabled = *p.Enabled
	}
	if p.FirstContact != nil {
		r.FirstContact = *p.FirstContact
		// The credential policy applies to adopt only, so moving a row off
		// adopt clears it. A patch that also names one is refused by
		// validation instead.
		if r.FirstContact != domain.FirstContactAdopt {
			r.FirstContactCredentialPolicyID = ""
		}
	}
	if p.FirstContactProjectID != nil {
		r.FirstContactProjectID = *p.FirstContactProjectID
	}
	if p.FirstContactOwnerUserID != nil {
		r.FirstContactOwnerUserID = *p.FirstContactOwnerUserID
	}
	if p.FirstContactCredentialPolicyID != nil {
		r.FirstContactCredentialPolicyID = *p.FirstContactCredentialPolicyID
	}
}

// Delete removes an issuer and its bindings. New mints stop at once; tokens
// already issued live out their 15 minutes.
func (s *ExternalIssuerService) Delete(ctx context.Context, accountID, id, actor string) error {
	if err := s.requireDB(); err != nil {
		return err
	}
	if !validUUID(id) {
		return errIssuerNotFound
	}
	err := s.inTx(ctx, actor, func(ctx context.Context) error {
		return notFoundOr(s.repo.Delete(ctx, id, accountID), errIssuerNotFound)
	})
	if err == nil {
		log.Info().Str("account_id", accountID).Str("id", id).Str("actor", actor).Msg("external issuer deleted")
	}
	return err
}

// Check runs what Create would fetch for issuer: its discovery document,
// then the key set it names, through the SSRF-guarded client. A fetch
// failure is a result (Reachable false, Error set), not an error; only an
// invalid issuer URL is an error.
func (s *ExternalIssuerService) Check(ctx context.Context, issuer string, kind domain.IssuerKind) (*JWKSCheck, error) {
	issuer = strings.TrimSpace(issuer)
	if err := domain.ValidateIssuerURL(issuer, s.cfg.AllowPrivateEndpoints); err != nil {
		return nil, validationToAPIError(err)
	}
	doc, err := s.discover(ctx, issuer, kind)
	if err != nil {
		var apiErr *IssuerAPIError
		if errors.As(err, &apiErr) {
			return &JWKSCheck{Error: apiErr.Code, KIDs: []string{}, CheckedAt: time.Now().UTC()}, nil
		}
		return nil, err
	}
	return s.probeJWKS(ctx, doc.JWKSURI, kind), nil
}

// Refresh re-reads an issuer's discovery document and moves the row to the
// key set it now names, after probing it. The only way jwks_uri changes.
func (s *ExternalIssuerService) Refresh(ctx context.Context, accountID, id, actor string) (*domain.ExternalIssuer, *JWKSCheck, error) {
	row, err := s.Get(ctx, accountID, id)
	if err != nil {
		return nil, nil, err
	}
	doc, err := s.discover(ctx, row.Issuer, row.Kind)
	if err != nil {
		return nil, nil, err
	}
	jwksURI := doc.JWKSURI
	check, err := s.requireJWKS(ctx, jwksURI, row.Kind)
	if err != nil {
		return nil, check, err
	}
	if jwksURI == row.JWKSURI {
		return row, check, nil
	}
	row.JWKSURI = jwksURI
	row.UpdatedBy = actor
	err = s.inTx(ctx, actor, func(ctx context.Context) error {
		return notFoundOr(s.repo.SetJWKSURI(ctx, row), errIssuerNotFound)
	})
	if err != nil {
		return nil, check, err
	}
	log.Info().Str("account_id", accountID).Str("id", id).Str("jwks_uri", jwksURI).Msg("external issuer keys re-discovered")
	return row, check, nil
}

// maxDiscoveryBytes bounds a discovery document.
const maxDiscoveryBytes = 256 << 10

// DiscoveryDocument is the part of an issuer's discovery document ZeroID
// reads.
type DiscoveryDocument struct {
	Issuer                string `json:"issuer"`
	JWKSURI               string `json:"jwks_uri"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
}

// discover fetches iss's discovery document: for an AAuth Agent Provider
// its /.well-known/aauth-agent.json (protocol draft, "Agent Provider
// Metadata"); for any other issuer its OpenID configuration or, when that
// cannot be fetched, RFC 8414 authorization server metadata, as a Workload
// Identity Provider that is an OAuth server but not an OpenID Provider
// publishes (draft-carleton-workload-authz-grant §6). A failure is answered
// as a 422 naming what was wrong.
func (s *ExternalIssuerService) discover(ctx context.Context, iss string, kind domain.IssuerKind) (*DiscoveryDocument, error) {
	allow := s.cfg.AllowPrivateEndpoints
	var doc *DiscoveryDocument
	var err error
	if kind == domain.IssuerKindAAuthAgentProvider {
		doc, err = FetchDiscovery(ctx, s.httpClient, iss, "aauth-agent.json", allow)
	} else if doc, err = FetchDiscovery(ctx, s.httpClient, iss, "openid-configuration", allow); errors.Is(err, errDiscoveryUnreachable) {
		if metadataURL, uerr := oauthServerMetadataURL(iss); uerr == nil {
			doc, err = fetchDiscoveryAt(ctx, s.httpClient, iss, metadataURL, allow)
		}
	}
	switch {
	case errors.Is(err, errDiscoveryUnreachable):
		return nil, issuerErr(http.StatusUnprocessableEntity, "discovery_unreachable",
			"the issuer's OpenID discovery document could not be fetched")
	case errors.Is(err, errDiscoveryIssuerMismatch):
		return nil, issuerErr(http.StatusUnprocessableEntity, "discovery_issuer_mismatch",
			"the discovery document at the issuer names a different issuer")
	case errors.Is(err, errDiscoveryNoJWKS):
		return nil, issuerErr(http.StatusUnprocessableEntity, "discovery_invalid",
			"the issuer's discovery document names no jwks_uri")
	case err != nil:
		return nil, issuerErr(http.StatusUnprocessableEntity, "discovery_invalid",
			"the issuer's discovery document names an unusable jwks_uri")
	}
	return doc, nil
}

// Errors of FetchDiscovery. ErrDiscoveryInvalid wraps those where the
// issuer answered with a document that can't be used: its own fault, unlike
// failing to reach it, which may be ours.
var (
	ErrDiscoveryInvalid        = errors.New("the discovery document is unusable")
	errDiscoveryUnreachable    = errors.New("the discovery document could not be fetched")
	errDiscoveryNoJWKS         = fmt.Errorf("%w: it names no jwks_uri", ErrDiscoveryInvalid)
	errDiscoveryIssuerMismatch = fmt.Errorf("%w: it names a different issuer", ErrDiscoveryInvalid)
)

// FetchDiscovery fetches iss's discovery document {iss}/.well-known/{document}
// (openid-configuration, or an AAuth role's metadata); see fetchDiscoveryAt.
func FetchDiscovery(ctx context.Context, client *http.Client, iss, document string, allowHTTP bool) (*DiscoveryDocument, error) {
	return fetchDiscoveryAt(ctx, client, iss, strings.TrimRight(iss, "/")+"/.well-known/"+document, allowHTTP)
}

// oauthServerMetadataURL is where RFC 8414 §3.1 publishes iss's authorization
// server metadata: the well-known path inserted between the host and any path
// the issuer has.
func oauthServerMetadataURL(iss string) (string, error) {
	u, err := url.Parse(iss)
	if err != nil || u.Host == "" {
		return "", fmt.Errorf("issuer %q is not an absolute URL", iss)
	}
	u.Path = "/.well-known/oauth-authorization-server" + strings.TrimRight(u.Path, "/")
	u.RawPath = ""
	u.RawQuery, u.Fragment = "", ""
	return u.String(), nil
}

// fetchDiscoveryAt fetches iss's discovery document at documentURL through
// client, refusing redirects and bodies over maxDiscoveryBytes. The
// document's issuer must equal iss exactly (OpenID Connect Discovery §4.3,
// RFC 8414 §3.3; the AAuth draft says the same), so a document served
// elsewhere cannot vouch for it, and its jwks_uri must be usable. The other
// endpoints are returned unchecked; a caller that uses one validates it.
func fetchDiscoveryAt(ctx context.Context, client *http.Client, iss, documentURL string, allowHTTP bool) (*DiscoveryDocument, error) {
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, documentURL, nil)
	if err != nil {
		return nil, errDiscoveryUnreachable
	}
	req.Header.Set("Accept", "application/json")
	// Discovery is served at the issuer itself (Entra and Okta do not
	// redirect), so a redirect is refused rather than followed.
	noRedirect := *client
	noRedirect.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	resp, err := noRedirect.Do(req)
	if err != nil {
		// A private address is reported as unreachable: a distinct answer
		// would let an admin probe internal DNS. The log keeps the reason.
		reason := "unreachable"
		if errors.Is(err, attestation.ErrPrivateAttestationEndpoint) {
			reason = "private_address"
		}
		log.Info().Err(err).Str("issuer", iss).Str("document", documentURL).Str("reason", reason).Msg("issuer discovery failed")
		return nil, errDiscoveryUnreachable
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		log.Info().Str("issuer", iss).Str("document", documentURL).Int("status", resp.StatusCode).Msg("issuer discovery failed")
		return nil, errDiscoveryUnreachable
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDiscoveryBytes+1))
	if err != nil || len(body) > maxDiscoveryBytes {
		return nil, errDiscoveryUnreachable
	}
	var doc DiscoveryDocument
	if err := json.Unmarshal(body, &doc); err != nil || doc.JWKSURI == "" {
		return nil, errDiscoveryNoJWKS
	}
	if doc.Issuer != iss {
		return nil, errDiscoveryIssuerMismatch
	}
	if err := domain.ValidateIssuerURL(doc.JWKSURI, allowHTTP); err != nil {
		return nil, fmt.Errorf("%w: it names an unusable jwks_uri: %w", ErrDiscoveryInvalid, err)
	}
	return &doc, nil
}

// requireJWKS probes and turns an unusable key set into a 422.
func (s *ExternalIssuerService) requireJWKS(ctx context.Context, jwksURI string, kind domain.IssuerKind) (*JWKSCheck, error) {
	check := s.probeJWKS(ctx, jwksURI, kind)
	if check.Error != "" {
		msg := "the issuer's JWKS could not be fetched"
		if check.Error == "jwks_empty" {
			msg = "the issuer's JWKS has no usable signing keys"
		}
		return check, issuerErr(http.StatusUnprocessableEntity, check.Error, msg)
	}
	return check, nil
}

func (s *ExternalIssuerService) probeJWKS(ctx context.Context, jwksURI string, kind domain.IssuerKind) *JWKSCheck {
	out := &JWKSCheck{JWKSURI: jwksURI, CheckedAt: time.Now().UTC(), KIDs: []string{}}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		out.Error = "jwks_unreachable"
		return out
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.httpClient.Do(req)
	if err != nil {
		// Folded into unreachable, as for discovery; the log keeps why.
		out.Error = "jwks_unreachable"
		log.Info().Err(err).Str("jwks_uri", jwksURI).
			Bool("private_address", errors.Is(err, attestation.ErrPrivateAttestationEndpoint)).Msg("JWKS probe failed")
		return out
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		out.Error = "jwks_unreachable"
		return out
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxJWKSProbeBytes+1))
	if err != nil || len(body) > maxJWKSProbeBytes {
		out.Error = "jwks_unreachable"
		return out
	}
	out.Reachable = true
	set, err := jwk.Parse(body)
	if err != nil {
		out.Error = "jwks_empty"
		return out
	}
	for i := 0; i < set.Len(); i++ {
		key, ok := set.Key(i)
		if !ok || !signingKey(key, kind) {
			continue
		}
		out.KeyCount++
		if kid, ok := key.KeyID(); ok && kid != "" {
			out.KIDs = append(out.KIDs, kid)
		}
	}
	if out.KeyCount == 0 {
		out.Error = "jwks_empty"
	}
	return out
}

// signingKey reports whether a JWK can verify a token of a row of kind: a
// key of an algorithm AAuth supports (aauth.SupportedAlgs) for an AAuth
// Agent Provider, else an RSA or EC key.
func signingKey(key jwk.Key, kind domain.IssuerKind) bool {
	if use, ok := key.KeyUsage(); ok && use != "" && use != string(jwk.ForSignature) {
		return false
	}
	if kind == domain.IssuerKindAAuthAgentProvider {
		pub, err := jwk.Export[crypto.PublicKey](key)
		return err == nil && aauth.AlgFor(pub) != ""
	}
	switch key.KeyType() {
	case jwa.RSA(), jwa.EC():
		return true
	}
	return false
}

// ── Bindings ─────────────────────────────────────────────────────────────────

// BindingInput is a create request for a credential binding.
type BindingInput struct {
	SubjectKey string
	IdentityID string
	Enabled    *bool
	// Client, when set, also creates or links the OAuth client the agent
	// presents on P1b/P1c.
	Client *BindingClientInput
}

// BindingClientInput names the presenting OAuth client. ClientID defaults to
// the subject key (on P1c the client_id is the ID token's aud).
type BindingClientInput struct {
	ClientID string
}

// BindingClientResult reports what happened to the presenting client.
type BindingClientResult struct {
	ClientID string `json:"client_id"`
	Created  bool   `json:"created"`
}

// CreateBinding binds a subject key under one of accountID's issuers to an
// identity in the same account. A binding for an identity that is not active
// is created disabled (D6: enabled on adoption).
func (s *ExternalIssuerService) CreateBinding(ctx context.Context, accountID, issuerID, actor string, in BindingInput) (*domain.IssuerBinding, *BindingClientResult, error) {
	if err := s.requireDB(); err != nil {
		return nil, nil, err
	}
	in.SubjectKey = strings.TrimSpace(in.SubjectKey)
	if in.SubjectKey == "" || len(in.SubjectKey) > domain.MaxSubjectKeyBytes {
		return nil, nil, issuerErr(http.StatusBadRequest, "invalid_subject_key",
			fmt.Sprintf("subject_key is required (at most %d bytes)", domain.MaxSubjectKeyBytes))
	}
	if !validUUID(issuerID) {
		return nil, nil, errIssuerNotFound
	}
	if !validUUID(in.IdentityID) {
		return nil, nil, issuerErr(http.StatusUnprocessableEntity, "identity_not_found", "identity_id names no identity in this account")
	}
	row, err := s.repo.Get(ctx, issuerID, accountID)
	if err != nil {
		return nil, nil, notFoundOr(err, errIssuerNotFound)
	}
	identity, err := s.identityLookup(ctx, in.IdentityID, []string{accountID})
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, issuerErr(http.StatusUnprocessableEntity, "identity_not_found", "identity_id names no identity in this account")
		}
		return nil, nil, err
	}
	enabled := in.Enabled == nil || *in.Enabled
	if identity.Status != domain.IdentityStatusActive {
		enabled = false
	}
	b := &domain.IssuerBinding{
		AccountID: accountID, IssuerID: issuerID, SubjectKey: in.SubjectKey,
		IdentityID: identity.ID, Enabled: enabled, CreatedBy: actor, UpdatedBy: actor,
		// Asked for disabled: an admin's decision, which adoption must not
		// undo. Disabled only for a non-active identity is not.
		ExplicitlyDisabled: in.Enabled != nil && !*in.Enabled,
	}
	var clientRes *BindingClientResult
	err = s.inTx(ctx, actor, func(ctx context.Context) error {
		// The issuer lock (taken by the conflict check) comes before the
		// row lock, the order Update takes them in, so the two never wait
		// on each other.
		if b.Enabled && row.Kind == domain.IssuerKindAAuthAgentProvider {
			if err := s.agentProviderBindingConflict(ctx, row, b.SubjectKey); err != nil {
				return err
			}
		}
		// Re-read the issuer locked: a delete committing between the read
		// above and this insert would otherwise leave a live binding under
		// a deleted issuer.
		if _, err := s.repo.GetForShare(ctx, issuerID, accountID); err != nil {
			return notFoundOr(err, errIssuerNotFound)
		}
		if err := s.repo.InsertBinding(ctx, b); err != nil {
			return bindingWriteError(err)
		}
		if in.Client != nil {
			current, err := s.identityForClient(ctx, identity)
			if err != nil {
				return err
			}
			res, err := s.ensurePresentingClient(ctx, current, in.Client, in.SubjectKey)
			if err != nil {
				return err
			}
			clientRes = res
		}
		return nil
	})
	if err != nil {
		return nil, nil, err
	}
	return b, clientRes, nil
}

// bindingWriteError maps the two binding unique indexes.
func bindingWriteError(err error) error {
	var pgErr interface{ Field(byte) string }
	if errors.As(err, &pgErr) && pgErr.Field('C') == "23505" {
		if strings.Contains(pgErr.Field('n'), "enabled_uq") {
			return issuerErr(http.StatusConflict, "binding_conflict",
				"another enabled binding already maps this subject key under this issuer")
		}
		return issuerErr(http.StatusConflict, "binding_exists", "this binding already exists")
	}
	return err
}

// ensurePresentingClient creates, or confirms, the OAuth client an agent
// presents on P1b/P1c: private_key_jwt with the identity's registered key,
// linked to the identity, allowed token-exchange and jwt-bearer. The client it
// creates uses its identity's key (domain.OAuthClient.UsesIdentityKey): it
// authenticates with the key the identity has at that moment, not the one it
// had when the client was created.
func (s *ExternalIssuerService) ensurePresentingClient(ctx context.Context, identity *domain.Identity, in *BindingClientInput, subjectKey string) (*BindingClientResult, error) {
	clientID := strings.TrimSpace(in.ClientID)
	if clientID == "" {
		clientID = subjectKey
	}
	// Checked before the lookup, so a reserved id is refused even when a row
	// registered under it before it was reserved is this identity's: a
	// binding must never confirm, let alone create, a client under a name the
	// deployment keeps for its own services.
	if s.oauthClientSvc.IsReservedClientID(clientID) {
		return nil, issuerErr(http.StatusBadRequest, "reserved_client_id",
			"this client_id is reserved and cannot be registered through a binding")
	}
	existing, err := s.oauthClientSvc.GetClientByClientID(ctx, clientID)
	switch {
	case err == nil:
		if existing.IdentityID != nil && *existing.IdentityID == identity.ID && existing.TokenEndpointAuthMethod == clientAuthMethodPrivateKeyJWT {
			// Linking again leaves no copy of a replaced key behind: the
			// clients that use the identity's key are given its current
			// key. A client registered with keys of its own keeps them.
			if err := s.syncIdentityKeyCopies(ctx, identity); err != nil {
				return nil, err
			}
			return &BindingClientResult{ClientID: clientID}, nil
		}
		return nil, issuerErr(http.StatusConflict, "client_conflict",
			"an OAuth client with this client_id exists and is not this identity's private_key_jwt client")
	case !errors.Is(err, ErrOAuthClientNotFound):
		return nil, err
	}
	jwks, err := identityJWKS(identity)
	if err != nil {
		return nil, issuerErr(http.StatusUnprocessableEntity, "identity_has_no_public_key",
			"the identity has no registered EC P-256 public key to authenticate its client with")
	}
	_, _, err = s.oauthClientSvc.RegisterClient(ctx, RegisterClientRequest{
		ClientID:                clientID,
		Name:                    "IdP client for " + identity.ExternalID,
		TokenEndpointAuthMethod: clientAuthMethodPrivateKeyJWT,
		JWKS:                    jwks,
		GrantTypes:              []string{grantTypeTokenExchangeURN, grantTypeJWTBearerURN},
		IdentityID:              identity.ID,
		IdentityAccountID:       identity.AccountID,
		IdentityProjectID:       identity.ProjectID,
		UsesIdentityKey:         true,
	})
	if err != nil {
		if errors.Is(err, ErrOAuthClientAlreadyExists) {
			return nil, issuerErr(http.StatusConflict, "client_conflict", "an OAuth client with this client_id already exists")
		}
		if errors.Is(err, ErrInvalidClientMetadata) {
			return nil, issuerErr(http.StatusBadRequest, "invalid_request", err.Error())
		}
		return nil, err
	}
	return &BindingClientResult{ClientID: clientID, Created: true}, nil
}

// syncIdentityKeyCopies gives the clients that use identity's key a copy of
// its current key. An identity with no usable key is left alone: such a
// client authenticates with nothing until the identity has one.
func (s *ExternalIssuerService) syncIdentityKeyCopies(ctx context.Context, identity *domain.Identity) error {
	jwks, err := identityJWKS(identity)
	if err != nil {
		if !errors.Is(err, errIdentityHasNoKey) {
			log.Warn().Err(err).Str("identity_id", identity.ID).
				Msg("the identity's public key is not a valid EC P-256 key; its clients authenticate with nothing")
		}
		return nil
	}
	_, err = s.oauthClientSvc.SyncIdentityKeyCopies(ctx, identity.ID, jwks)
	return err
}

// identityForClient reads identity again for the presenting client, inside
// the binding's transaction and under a share lock that holds until it ends.
// The client copies the identity's key, and the lock keeps a key change from
// committing between that read and the client write: the change commits first
// and is read here, or it waits and then rewrites the copy.
func (s *ExternalIssuerService) identityForClient(ctx context.Context, identity *domain.Identity) (*domain.Identity, error) {
	if s.cfg.IdentityForShare == nil {
		return identity, nil
	}
	locked, err := s.cfg.IdentityForShare(ctx, identity.ID, identity.AccountID)
	if err != nil {
		return nil, notFoundOr(err, issuerErr(http.StatusUnprocessableEntity, "identity_not_found",
			"identity_id names no identity in this account"))
	}
	return locked, nil
}

// ListBindings returns an issuer's bindings, or only identityID's when it
// is non-empty.
func (s *ExternalIssuerService) ListBindings(ctx context.Context, accountID, issuerID, identityID string) ([]*domain.IssuerBinding, error) {
	if identityID != "" && !validUUID(identityID) {
		return nil, issuerErr(http.StatusBadRequest, "invalid_identity_id", "identity_id must be a UUID")
	}
	if _, err := s.Get(ctx, accountID, issuerID); err != nil {
		return nil, err
	}
	return s.repo.ListBindings(ctx, accountID, issuerID, identityID)
}

// ListAccountBindings returns the account's bindings under every issuer, or
// only identityID's when it is non-empty: one query where a caller would
// otherwise walk every issuer.
func (s *ExternalIssuerService) ListAccountBindings(ctx context.Context, accountID, identityID string) ([]*domain.IssuerBinding, error) {
	if err := s.requireDB(); err != nil {
		return nil, err
	}
	if identityID != "" && !validUUID(identityID) {
		return nil, issuerErr(http.StatusBadRequest, "invalid_identity_id", "identity_id must be a UUID")
	}
	return s.repo.ListBindings(ctx, accountID, "", identityID)
}

// GetBinding returns one binding.
func (s *ExternalIssuerService) GetBinding(ctx context.Context, accountID, issuerID, id string) (*domain.IssuerBinding, error) {
	if err := s.requireDB(); err != nil {
		return nil, err
	}
	if !validUUID(issuerID) || !validUUID(id) {
		return nil, errBindingNotFound
	}
	b, err := s.repo.GetBinding(ctx, id, issuerID, accountID)
	if err != nil {
		return nil, notFoundOr(err, errBindingNotFound)
	}
	return b, nil
}

// SetBindingEnabled enables or disables a binding. Enabling needs an active
// identity and no other enabled binding for the same subject key. With
// unlessExplicitlyDisabled an enable applies only if no admin disabled the
// binding, decided atomically (the deployer's enable at adoption).
func (s *ExternalIssuerService) SetBindingEnabled(ctx context.Context, accountID, issuerID, id, actor string, enabled, unlessExplicitlyDisabled bool) (*domain.IssuerBinding, error) {
	b, err := s.GetBinding(ctx, accountID, issuerID, id)
	if err != nil {
		return nil, err
	}
	if enabled {
		identity, err := s.identityLookup(ctx, b.IdentityID, []string{accountID})
		if err != nil {
			return nil, err
		}
		if identity.Status != domain.IdentityStatusActive {
			return nil, issuerErr(http.StatusConflict, "identity_not_active",
				fmt.Sprintf("the identity is %s; a binding is enabled only for an active (adopted) identity", identity.Status))
		}
	}
	row, err := s.repo.Get(ctx, issuerID, accountID)
	if err != nil {
		return nil, notFoundOr(err, errIssuerNotFound)
	}
	b.Enabled = enabled
	b.ExplicitlyDisabled = !enabled
	b.UpdatedBy = actor
	err = s.inTx(ctx, actor, func(ctx context.Context) error {
		if enabled && row.Kind == domain.IssuerKindAAuthAgentProvider {
			if err := s.agentProviderBindingConflict(ctx, row, b.SubjectKey); err != nil {
				return err
			}
		}
		if err := s.repo.UpdateBinding(ctx, b, enabled && unlessExplicitlyDisabled); err != nil {
			if errors.Is(err, postgres.ErrBindingExplicitlyDisabled) {
				return issuerErr(http.StatusConflict, "binding_explicitly_disabled",
					"an admin disabled this binding; it is enabled only by an explicit request")
			}
			if errors.Is(err, sql.ErrNoRows) {
				return errBindingNotFound
			}
			return bindingWriteError(err)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return b, nil
}

// DeleteBinding removes a binding.
func (s *ExternalIssuerService) DeleteBinding(ctx context.Context, accountID, issuerID, id, actor string) error {
	if err := s.requireDB(); err != nil {
		return err
	}
	if !validUUID(issuerID) || !validUUID(id) {
		return errBindingNotFound
	}
	return s.inTx(ctx, actor, func(ctx context.Context) error {
		return notFoundOr(s.repo.DeleteBinding(ctx, id, issuerID, accountID), errBindingNotFound)
	})
}

// ── helpers ──────────────────────────────────────────────────────────────────

func (s *ExternalIssuerService) inTx(ctx context.Context, actor string, fn func(ctx context.Context) error) error {
	return s.repo.DB().RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		ctx = postgres.WithTx(ctx, tx)
		if err := s.repo.SetAuditActor(ctx, actor); err != nil {
			return err
		}
		return fn(ctx)
	})
}

func notFoundOr(err, notFound error) error {
	if err != nil && errors.Is(err, sql.ErrNoRows) {
		return notFound
	}
	return err
}

func validationToAPIError(err error) error {
	var ve *domain.IssuerValidationError
	if errors.As(err, &ve) {
		status := http.StatusBadRequest
		if ve.Code == "shared_issuer_requires_constraints" {
			status = http.StatusUnprocessableEntity
		}
		return issuerErr(status, ve.Code, ve.Message)
	}
	return err
}

func validUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		switch i {
		case 8, 13, 18, 23:
			if c != '-' {
				return false
			}
		default:
			if !strings.ContainsRune("0123456789abcdefABCDEF", c) {
				return false
			}
		}
	}
	return true
}

func cloneStringMap(m map[string]string) map[string]string {
	if m == nil {
		return nil
	}
	out := make(map[string]string, len(m))
	for k, v := range m {
		out[k] = v
	}
	return out
}

func cloneConstraints(m map[string][]string) map[string][]string {
	if m == nil {
		return nil
	}
	out := make(map[string][]string, len(m))
	for k, v := range m {
		out[k] = slices.Clone(v)
	}
	return out
}
