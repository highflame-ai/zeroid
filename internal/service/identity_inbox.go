package service

// Discovered identities across an account (ADR 0009 Amendment 2,
// highflame-architecture#503): the deployer keeps unadopted agents in one
// project of the account (Highflame's hidden discovery inbox), and adoption
// may move an agent into another project. ZeroID knows nothing about inboxes:
// every rule here is stated in terms of the request's account and project and
// the identity's own columns. docs/identity-lifecycle.md ("One discovered row
// per agent", "Adopting into a project") describes the behaviour.

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// Codes of the inbox operations' refusals. They are part of the API
// contract (ADR 0009 Amendment 2 (c)): Admin passes the 409s through.
const (
	MoveCodeInvalidField             = "invalid_field"
	MoveCodePolicyNotFound           = "credential_policy_not_found"
	MoveCodeIdentityNotFound         = "identity_not_found"
	MoveCodeIdentityNotDiscovered    = "identity_not_discovered"
	MoveCodeIdentityHasCredentials   = "identity_has_credentials"
	MoveCodeIdentityHasRelatives     = "identity_has_relatives"
	MoveCodeIdentityHasEnabledBind   = "identity_has_enabled_binding"
	MoveCodeExternalIDTaken          = "external_id_taken"
	MoveCodeIdentityChanged          = "identity_changed"
	MoveCodeCallerIdentityNotAllowed = "caller_identity_not_allowed"
	// MoveCodeIdentityIsApprovalChannel: the identity, or a row a merge
	// would delete, is an approval channel (sub_type approval_channel), which
	// only a trusted write moves and nothing merges away.
	MoveCodeIdentityIsApprovalChannel = "identity_is_approval_channel"
)

// approvalChannelConflict is the refusal of a move or merge that would touch
// an approval channel (sub_type approval_channel).
func approvalChannelConflict(format string, args ...any) *IdentityMoveError {
	return moveConflict(MoveCodeIdentityIsApprovalChannel, format, args...)
}

// IdentityMoveError is a refused inbox operation (adopt-into-project,
// dismiss back to a project, relocate, locate). Status is the HTTP status,
// Code the stable machine-readable code.
type IdentityMoveError struct {
	Status  int
	Code    string
	Message string
}

func (e *IdentityMoveError) Error() string { return e.Message }

func moveError(status int, code, format string, args ...any) *IdentityMoveError {
	return &IdentityMoveError{Status: status, Code: code, Message: fmt.Sprintf(format, args...)}
}

func moveInvalid(format string, args ...any) *IdentityMoveError {
	return moveError(400, MoveCodeInvalidField, format, args...)
}

func moveConflict(code, format string, args ...any) *IdentityMoveError {
	return moveError(409, code, format, args...)
}

// validMoveProject checks a project id a move would write into the
// identity's project_id and WIMSE URI.
func validMoveProject(field, projectID string) error {
	if strings.TrimSpace(projectID) == "" {
		return moveInvalid("%s is required", field)
	}
	if len(projectID) > 255 {
		return moveInvalid("%s is longer than 255 bytes", field)
	}
	if err := domain.ValidateSPIFFEPathSegment(field, projectID); err != nil {
		return moveInvalid("%s", err.Error())
	}
	return nil
}

// refuseMoveByCallerIdentity refuses an inbox operation on a request
// authenticated as an identity, with 403 caller_identity_not_allowed: moving
// identities between projects, and reading an agent's rows across the
// account, are the deployer's, never an agent's. Every inbox operation calls
// it first, so the coded refusal is what the routes answer.
func refuseMoveByCallerIdentity(ctx context.Context) error {
	if _, byIdentity := CallerIdentityFromContext(ctx); byIdentity {
		return moveError(403, MoveCodeCallerIdentityNotAllowed, "a calling identity cannot move identities between projects")
	}
	return nil
}

// ── Account-wide reconcile (Amendment 2 (a)) ─────────────────────────────────

// errDiscoveredRetry asks UpsertDiscoveredIdentity to look the agent up
// again: a concurrent write moved or created a row between the lookup and
// the write.
var errDiscoveredRetry = errors.New("discovered ingest raced a concurrent write")

// maxDiscoveredAttempts bounds the lookups one ingest makes when it races
// concurrent writes of the same agent.
const maxDiscoveredAttempts = 3

// reconcileAcrossAccount applies steps 1 and 2 of the account-wide reconcile:
// the rows of the account with the request's (origin, external_id), in any
// project. With any row that is not discovered, every such row is reconciled
// (and the discovered one too, when there is one), nothing is created, and
// the returned row is the latest adopted. Otherwise the one discovered row is
// reconciled where it is. found is false when the account has no such row.
func (s *IdentityService) reconcileAcrossAccount(ctx context.Context, req DiscoveredIdentityRequest) (identity *domain.Identity, found bool, err error) {
	rows, err := s.repo.ListByOriginExternalIDInAccount(ctx, req.AccountID, req.Origin, req.ExternalID)
	if err != nil {
		return nil, false, err
	}
	if len(rows) == 0 {
		return nil, false, nil
	}
	var representative *domain.Identity
	for _, row := range rows {
		reconciled, _, err := s.reconcileDiscovered(ctx, row, req)
		if err != nil {
			if errors.Is(err, ErrIdentityChanged) {
				return nil, true, errDiscoveredRetry
			}
			return nil, true, err
		}
		// rows is ordered latest adopted_at first, then latest created_at:
		// the first non-discovered row is the one to return. With none, the
		// discovered row (at most one, INV-DSC-004) is.
		if representative == nil || (representative.Status == domain.IdentityStatusDiscovered && reconciled.Status != domain.IdentityStatusDiscovered) {
			representative = reconciled
		}
	}
	return representative, true, nil
}

// ── Adopt into a project (Amendment 2 (c)) ───────────────────────────────────

// AdoptIntoProjectRequest is the body of POST /identities/{id}/adopt-into-project.
type AdoptIntoProjectRequest struct {
	// ProjectID is the project the identity moves into. The caller (Admin)
	// has checked it belongs to the account; ZeroID never changes account_id.
	ProjectID          string
	OwnerUserID        string
	CredentialPolicyID string
}

// AdoptIntoProject moves a discovered identity from the request's project
// into req.ProjectID and adopts it there, in one transaction: project_id,
// the WIMSE URI rebuilt for the target, the credential policy (req's, else
// the target's default), the owner, status pending and adopted_at, plus an
// identity.adopted audit row naming both projects. Refused (IdentityMoveError)
// unless the identity is discovered, holds no credential, has no relatives in
// the registration tree, and the target holds no row with its external_id.
func (s *IdentityService) AdoptIntoProject(ctx context.Context, id, accountID, projectID string, req AdoptIntoProjectRequest) (*domain.Identity, error) {
	if err := refuseMoveByCallerIdentity(ctx); err != nil {
		return nil, err
	}
	target := req.ProjectID
	if err := validMoveProject("project_id", target); err != nil {
		return nil, err
	}
	if target == projectID {
		return nil, moveInvalid("project_id must differ from the identity's current project")
	}
	if strings.TrimSpace(req.OwnerUserID) == "" {
		return nil, moveInvalid("owner_user_id is required")
	}
	if len(req.OwnerUserID) > 255 {
		return nil, moveInvalid("owner_user_id is longer than 255 bytes")
	}

	// The identity is found first, so a request that names no discovered
	// identity creates nothing in the target (no default policy either).
	before, err := s.repo.GetByID(ctx, id, accountID, projectID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, moveError(404, MoveCodeIdentityNotFound, "identity not found in this account and project")
		}
		return nil, err
	}
	if before.Status != domain.IdentityStatusDiscovered {
		return nil, moveConflict(MoveCodeIdentityNotDiscovered, "the identity is %s, not discovered; only a discovered identity is adopted into a project", before.Status)
	}

	// The policy is resolved before the transaction: a default created
	// inside it would abort the transaction on a concurrent creation instead
	// of being read back.
	policyID, err := s.targetPolicy(ctx, accountID, target, req.CredentialPolicyID)
	if err != nil {
		return nil, err
	}

	var moved *domain.Identity
	err = s.repo.RunInTx(ctx, func(ctx context.Context) error {
		identity, err := s.lockForMove(ctx, before, projectID, domain.IdentityStatusDiscovered)
		if err != nil {
			return err
		}
		if err := s.checkMovable(ctx, identity.self, identity.others, target, false); err != nil {
			return err
		}
		next := *identity.self
		if err := s.placeInProject(&next, target); err != nil {
			return err
		}
		now := time.Now()
		next.CredentialPolicyID = policyID
		next.OwnerUserID = req.OwnerUserID
		next.Status = domain.IdentityStatusPending
		next.AdoptedAt = &now
		next.UpdatedAt = now
		if err := s.moveRow(ctx, &next, projectID, domain.IdentityStatusDiscovered); err != nil {
			return err
		}
		if err := s.repo.InsertIdentityAudit(ctx, &next, target, postgres.AuditActionIdentityAdopted, map[string]any{
			"from_project_id":      projectID,
			"to_project_id":        target,
			"owner_user_id":        next.OwnerUserID,
			"credential_policy_id": next.CredentialPolicyID,
		}); err != nil {
			return err
		}
		moved = &next
		return nil
	})
	if err != nil {
		return nil, err
	}
	return moved, nil
}

// targetPolicy returns the credential policy a move into target assigns:
// supplied, which must be an active, unexpired policy of (accountID, target),
// or the target's default, created when missing. No policy makes an identity
// an approval channel (its sub_type does), so neither needs a trusted write.
func (s *IdentityService) targetPolicy(ctx context.Context, accountID, target, supplied string) (string, error) {
	if s.policySvc == nil {
		return "", errors.New("identity service is missing credential policy dependency")
	}
	if supplied == "" {
		p, err := s.policySvc.EnsureDefaultPolicy(ctx, accountID, target)
		if err != nil {
			return "", fmt.Errorf("ensure the target project's default credential policy: %w", err)
		}
		return p.ID, nil
	}
	notFound := moveError(400, MoveCodePolicyNotFound, "credential_policy_id is not an active credential policy of the target project")
	if !validUUID(supplied) {
		return "", notFound
	}
	policy, err := s.policySvc.GetPolicy(ctx, supplied, accountID, target)
	if err != nil {
		if errors.Is(err, ErrPolicyNotFound) {
			return "", notFound
		}
		return "", err
	}
	if !policy.IsActive || policy.IsExpired() {
		return "", notFound
	}
	return policy.ID, nil
}

// lockedAgent is an identity locked for a move with every other identity of
// the account that shares its external_id.
type lockedAgent struct {
	self   *domain.Identity
	others []*domain.Identity
}

// lockForMove locks, in id order, every identity of the account with
// before's external_id (the lock order every move takes), and returns before
// as locked. It is identity_changed when the row is gone, has left
// projectID, or no longer has status.
func (s *IdentityService) lockForMove(ctx context.Context, before *domain.Identity, projectID string, status domain.IdentityStatus) (*lockedAgent, error) {
	rows, err := s.repo.ListByExternalIDInAccountForUpdate(ctx, before.AccountID, before.ExternalID)
	if err != nil {
		return nil, err
	}
	out := &lockedAgent{}
	for _, row := range rows {
		if row.ID == before.ID {
			out.self = row
			continue
		}
		out.others = append(out.others, row)
	}
	if out.self == nil || out.self.ProjectID != projectID || out.self.Status != status {
		return nil, moveConflict(MoveCodeIdentityChanged, "the identity changed while the request was applied; read it again")
	}
	return out, nil
}

// checkMovable refuses moving identity into target: it holds a credential,
// has relatives, or target holds another row with its external_id. With
// mergeSameAgent, a discovered row of the same agent (same origin) in the
// target does not count: the caller merges it first.
func (s *IdentityService) checkMovable(ctx context.Context, identity *domain.Identity, others []*domain.Identity, target string, mergeSameAgent bool) error {
	holds, err := s.repo.HoldsCredential(ctx, identity.ID)
	if err != nil {
		return err
	}
	if holds {
		return moveConflict(MoveCodeIdentityHasCredentials, "the identity holds a credential (a service key, an unrevoked token or refresh token, or an OAuth client); it is not moved")
	}
	related, err := s.repo.HasRelatives(ctx, identity)
	if err != nil {
		return err
	}
	if related {
		return moveConflict(MoveCodeIdentityHasRelatives, "the identity has a parent or children in the registration tree; it is not moved")
	}
	if IsApprovalChannel(identity) && !TrustedApprovalChannelWrite(ctx) {
		return approvalChannelConflict("the identity is an approval channel; only a trusted write moves it")
	}
	for _, other := range others {
		if other.ProjectID != target {
			continue
		}
		if mergeSameAgent && sameDiscoveredAgent(identity, other) {
			continue
		}
		return moveConflict(MoveCodeExternalIDTaken, "the target project already holds an identity with external_id %q", identity.ExternalID)
	}
	return nil
}

// sameDiscoveredAgent reports whether other is a discovered row of the same
// agent as identity: same account, origin and external_id.
func sameDiscoveredAgent(identity, other *domain.Identity) bool {
	return other.Status == domain.IdentityStatusDiscovered && other.AccountID == identity.AccountID &&
		other.Origin == identity.Origin && other.ExternalID == identity.ExternalID
}

// placeInProject sets identity's project to target and rebuilds its WIMSE
// URI for it.
func (s *IdentityService) placeInProject(identity *domain.Identity, target string) error {
	uri, err := domain.BuildWIMSEURI(s.wimseDomain, identity.AccountID, target, identity.IdentityType, identity.ExternalID)
	if err != nil {
		return moveInvalid("%s", err.Error())
	}
	identity.ProjectID = target
	identity.WIMSEURI = uri
	return nil
}

// moveRow writes identity (already placed in its new project) over the row
// still in fromProject with priorStatus, mapping the store's refusals.
func (s *IdentityService) moveRow(ctx context.Context, identity *domain.Identity, fromProject string, priorStatus domain.IdentityStatus) error {
	err := s.repo.MoveIdentity(ctx, identity, fromProject, priorStatus)
	switch {
	case err == nil:
		return nil
	case errors.Is(err, postgres.ErrIdentityChanged):
		return moveConflict(MoveCodeIdentityChanged, "the identity changed while the request was applied; read it again")
	case isDuplicateKeyError(err):
		return moveConflict(MoveCodeExternalIDTaken, "the target project already holds an identity with external_id %q", identity.ExternalID)
	case isCredentialPolicyGoneError(err):
		return moveError(400, MoveCodePolicyNotFound, "the credential policy was deleted while the request was applied")
	}
	return err
}

// ── Un-adopt back to a project (Amendment 2 (d)) ─────────────────────────────

// revertAdoption reverts a pending identity to discovered (owner cleared,
// adopted_at cleared, credential policy the destination's default) and, when
// dest differs from its project, moves it to dest in the same transaction.
// Any other discovered row of the same agent in the account is merged into
// it, so the one-discovered-row index holds: the returning row wins.
func (s *IdentityService) revertAdoption(ctx context.Context, before *domain.Identity, dest string) (*domain.Identity, error) {
	moving := dest != before.ProjectID
	if moving {
		if err := refuseMoveByCallerIdentity(ctx); err != nil {
			return nil, err
		}
		if err := validMoveProject("return_to_project_id", dest); err != nil {
			return nil, err
		}
	}
	// An approval channel is reverted only by a trusted write. Checked
	// before the default policy is resolved, so a refused request creates
	// nothing in dest, and again on the locked row.
	if err := refuseUntrustedChannelRevert(ctx, before); err != nil {
		return nil, err
	}
	// Every discovered identity carries its project's default policy from
	// birth, so a reverted one does too. Resolved before the transaction.
	defaultPolicy, err := s.resolveIdentityPolicyID(ctx, before.AccountID, dest, "")
	if err != nil {
		return nil, fmt.Errorf("resolve default policy on dismiss: %w", err)
	}

	var reverted *domain.Identity
	err = s.repo.RunInTx(ctx, func(ctx context.Context) error {
		locked, err := s.lockForMove(ctx, before, before.ProjectID, before.Status)
		if err != nil {
			var me *IdentityMoveError
			if !moving && errors.As(err, &me) && me.Code == MoveCodeIdentityChanged {
				// The in-place revert has always answered a lost race as
				// ErrIdentityChanged.
				return fmt.Errorf("%w: the identity changed while it was dismissed", ErrIdentityChanged)
			}
			return err
		}
		identity := locked.self
		if err := refuseUntrustedChannelRevert(ctx, identity); err != nil {
			return err
		}
		if moving {
			if err := s.checkMovable(ctx, identity, locked.others, dest, true); err != nil {
				return err
			}
		}
		next := *identity
		// Placed before the merges, so their audit rows name the project the
		// winner ends in.
		if moving {
			if err := s.placeInProject(&next, dest); err != nil {
				return err
			}
		}
		for _, other := range locked.others {
			if !sameDiscoveredAgent(&next, other) {
				continue
			}
			// Nothing is merged into an approval channel, trusted or not:
			// its bindings and source_id change only through its own writes.
			if IsApprovalChannel(&next) {
				return approvalChannelConflict("the identity is an approval channel; another discovered identity of the same agent is never merged into it")
			}
			// A calling identity reverts only its own child, in its own
			// project: it never deletes a row elsewhere in the account.
			if _, byIdentity := CallerIdentityFromContext(ctx); byIdentity {
				return moveError(403, MoveCodeCallerIdentityNotAllowed, "a calling identity cannot revert an adoption that merges another discovered identity of the agent")
			}
			holds, err := s.repo.HoldsCredential(ctx, other.ID)
			if err != nil {
				return err
			}
			if holds {
				return moveConflict(MoveCodeIdentityHasCredentials, "another discovered identity of the same agent holds a credential and cannot be merged")
			}
			related, err := s.repo.HasRelatives(ctx, other)
			if err != nil {
				return err
			}
			if related {
				return moveConflict(MoveCodeIdentityHasRelatives, "another discovered identity of the same agent has relatives in the registration tree and cannot be merged")
			}
			enabled, err := s.repo.HasEnabledBinding(ctx, other.ID)
			if err != nil {
				return err
			}
			if enabled {
				return moveConflict(MoveCodeIdentityHasEnabledBind, "another discovered identity of the same agent has an enabled issuer binding and cannot be merged")
			}
			// A merge never deletes an approval channel, trusted or not.
			if IsApprovalChannel(other) {
				return approvalChannelConflict("another discovered identity of the same agent is an approval channel and cannot be merged")
			}
			if err := s.repo.MergeDiscoveredInto(ctx, &next, other, "unadopted", nil); err != nil {
				return mergeStoreError(err)
			}
		}
		next.Status = domain.IdentityStatusDiscovered
		next.OwnerUserID = ""
		next.CredentialPolicyID = defaultPolicy
		next.AdoptedAt = nil
		next.UpdatedAt = time.Now()
		if err := s.moveRow(ctx, &next, identity.ProjectID, identity.Status); err != nil {
			var me *IdentityMoveError
			if !moving && errors.As(err, &me) && me.Code == MoveCodeIdentityChanged {
				return fmt.Errorf("%w: the identity changed while it was dismissed", ErrIdentityChanged)
			}
			return err
		}
		if moving {
			if err := s.repo.InsertIdentityAudit(ctx, &next, dest, postgres.AuditActionIdentityMoved, map[string]any{
				"from_project_id": identity.ProjectID,
				"to_project_id":   dest,
				"reason":          "unadopted",
			}); err != nil {
				return err
			}
		}
		reverted = &next
		return nil
	})
	if err != nil {
		return nil, err
	}
	return reverted, nil
}

// mergeStoreError maps the store's refusal to merge or supersede an
// approval channel to 409 identity_is_approval_channel.
func mergeStoreError(err error) error {
	if errors.Is(err, postgres.ErrApprovalChannelMerge) {
		return approvalChannelConflict("an approval channel is never merged away, merged into or superseded")
	}
	return err
}

// discoveredRowIndex is migration 080's index: one discovered row per
// (account_id, origin, external_id).
const discoveredRowIndex = "identities_discovered_account_origin_external_uq"

// discoveredRowConflict maps a write refused by discoveredRowIndex (another
// discovered row of the same agent exists in the account) to 409
// external_id_taken, and returns any other error unchanged.
func discoveredRowConflict(err error) error {
	var pgErr interface{ Field(byte) string }
	if errors.As(err, &pgErr) && pgErr.Field('C') == "23505" && pgErr.Field('n') == discoveredRowIndex {
		return moveConflict(MoveCodeExternalIDTaken, "another discovered identity of the same agent exists in the account")
	}
	return err
}

// refuseUntrustedChannelRevert refuses reverting the adoption of an
// approval channel (sub_type approval_channel) without a trusted write.
func refuseUntrustedChannelRevert(ctx context.Context, identity *domain.Identity) error {
	if IsApprovalChannel(identity) && !TrustedApprovalChannelWrite(ctx) {
		return approvalChannelConflict("the identity is an approval channel; only a trusted write reverts its adoption")
	}
	return nil
}

// ── Relocate (Amendment 2 (e)) ───────────────────────────────────────────────

// Relocation bounds.
const (
	DefaultRelocateLimit = 500
	MaxRelocateLimit     = 1000
)

// RelocateSkip is one identity a relocation left where it is, and why.
type RelocateSkip struct {
	ID     string `json:"id"`
	Reason string `json:"reason"`
}

// RelocateResult counts what a relocation did, or with dry_run would do.
type RelocateResult struct {
	Moved      int            `json:"moved"`
	Merged     int            `json:"merged"`
	Superseded int            `json:"superseded"`
	Remaining  int            `json:"remaining"`
	Skipped    []RelocateSkip `json:"skipped"`
}

type relocateRequesterKey struct{}

func withRelocateRequester(ctx context.Context, caller string) context.Context {
	return context.WithValue(ctx, relocateRequesterKey{}, caller)
}

// relocateRequester is the caller that asked for a relocation.
func relocateRequester(ctx context.Context) string {
	caller, _ := ctx.Value(relocateRequesterKey{}).(string)
	return caller
}

// errRelocateDryRun rolls a dry-run group's transaction back.
var errRelocateDryRun = errors.New("relocate dry run")

// RelocateDiscovered moves the account's discovered identities that are
// outside dest into dest, one external_id group per transaction, up to limit
// groups that change anything. In each group a discovered row whose agent is
// adopted elsewhere in the account (a row of the same origin that is not
// discovered) is deleted with an identity.superseded audit row; the other
// discovered rows, with any already in dest, are merged into one winner
// (migration 080's rule), which moves into dest with its WIMSE URI rebuilt
// and dest's default policy. A row holding a credential, with relatives, or
// whose external_id dest holds on a row that is not discovered is skipped
// and listed. Idempotent: with nothing left outside dest it returns zeros.
func (s *IdentityService) RelocateDiscovered(ctx context.Context, accountID, dest string, dryRun bool, limit int) (*RelocateResult, error) {
	if err := refuseMoveByCallerIdentity(ctx); err != nil {
		return nil, err
	}
	if err := validMoveProject("X-Project-ID", dest); err != nil {
		return nil, err
	}
	switch {
	case limit == 0:
		limit = DefaultRelocateLimit
	case limit < 0 || limit > MaxRelocateLimit:
		return nil, moveInvalid("limit must be between 1 and %d", MaxRelocateLimit)
	}
	// The rows' modified_by and the audit actor name the relocation; the
	// identity.moved rows also name who asked for it.
	requestedBy := middleware.GetCallerName(ctx)
	if requestedBy == "" {
		requestedBy = "unknown"
	}
	if len(requestedBy) > 255 {
		requestedBy = requestedBy[:255]
	}
	ctx = withRelocateRequester(middleware.SetCallerName(ctx, middleware.SystemCallerPrefix+"discovery_relocate"), requestedBy)

	keys, err := s.repo.ListDiscoveredExternalIDsOutside(ctx, accountID, dest)
	if err != nil {
		return nil, err
	}
	result := &RelocateResult{Skipped: []RelocateSkip{}}
	if len(keys) == 0 {
		return result, nil
	}
	policyID := ""
	if !dryRun {
		p, err := s.policySvc.EnsureDefaultPolicy(ctx, accountID, dest)
		if err != nil {
			return nil, fmt.Errorf("ensure the destination's default credential policy: %w", err)
		}
		policyID = p.ID
	}
	acted := 0
	for i, key := range keys {
		if acted >= limit {
			result.Remaining += len(keys) - i
			break
		}
		group, raced, err := s.relocateGroup(ctx, accountID, dest, key, policyID, dryRun)
		if err != nil {
			return result, fmt.Errorf("relocate external_id %q: %w", key, err)
		}
		result.Moved += group.Moved
		result.Merged += group.Merged
		result.Superseded += group.Superseded
		result.Skipped = append(result.Skipped, group.Skipped...)
		if raced {
			// Rolled back: still to do, so the caller repeats.
			result.Remaining++
		}
		if group.Moved+group.Merged+group.Superseded > 0 {
			acted++
		}
	}
	return result, nil
}

// relocateGroup relocates one external_id group in its own transaction,
// rolled back on a dry run. A concurrent write that wins the group between
// its lock and its move (a row with its external_id inserted into dest, or
// the winner changed) rolls the group back, which is then listed as skipped
// with the refusal's code (identity_changed when the destination's policy
// was deleted meanwhile) rather than failing the whole relocation, along
// with the rows the group skipped anyway; raced reports it, so the group
// counts as remaining.
func (s *IdentityService) relocateGroup(ctx context.Context, accountID, dest, externalID, policyID string, dryRun bool) (out *RelocateResult, raced bool, err error) {
	out = &RelocateResult{}
	winnerID := ""
	var planned []RelocateSkip
	err = s.repo.RunInTx(ctx, func(ctx context.Context) error {
		rows, err := s.repo.ListByExternalIDInAccountForUpdate(ctx, accountID, externalID)
		if err != nil {
			return err
		}
		plan, err := s.planRelocation(ctx, rows, dest)
		if err != nil {
			return err
		}
		out.Skipped = plan.skipped
		planned = plan.skipped
		out.Superseded = len(plan.supersede)
		out.Merged = len(plan.losers)
		if plan.winner != nil && plan.winner.ProjectID != dest {
			out.Moved = 1
		}
		if dryRun {
			return errRelocateDryRun
		}
		requestedBy := map[string]any{"requested_by": relocateRequester(ctx)}
		for _, sup := range plan.supersede {
			if err := s.repo.SupersedeDiscovered(ctx, sup.row, sup.adopted, sup.reason, requestedBy); err != nil {
				return mergeStoreError(err)
			}
		}
		if plan.winner == nil {
			return nil
		}
		winnerID = plan.winner.ID
		from := plan.winner.ProjectID
		moving := from != dest
		next := *plan.winner
		// Placed before the merges, so their audit rows name the project the
		// winner ends in. The losers are deleted before the winner's row
		// moves, so one already in dest frees its external_id first.
		if moving {
			if err := s.placeInProject(&next, dest); err != nil {
				return err
			}
		}
		for _, loser := range plan.losers {
			if err := s.repo.MergeDiscoveredInto(ctx, &next, loser, "relocated", requestedBy); err != nil {
				return mergeStoreError(err)
			}
		}
		if !moving {
			if next.SourceID != plan.winner.SourceID {
				// A merged loser's source_id was carried over: write it
				// where the winner already is.
				return s.moveRow(ctx, &next, from, domain.IdentityStatusDiscovered)
			}
			return nil
		}
		next.CredentialPolicyID = policyID
		if err := s.moveRow(ctx, &next, from, domain.IdentityStatusDiscovered); err != nil {
			return err
		}
		return s.repo.InsertIdentityAudit(ctx, &next, dest, postgres.AuditActionIdentityMoved, map[string]any{
			"from_project_id": from,
			"to_project_id":   dest,
			"reason":          "relocated",
			"requested_by":    relocateRequester(ctx),
		})
	})
	if err != nil && !errors.Is(err, errRelocateDryRun) {
		var me *IdentityMoveError
		if winnerID != "" && errors.As(err, &me) {
			reason := ""
			switch me.Code {
			case MoveCodeExternalIDTaken, MoveCodeIdentityChanged:
				reason = me.Code
			case MoveCodeIdentityIsApprovalChannel:
				// The store's second line refused a merge the plan should
				// have skipped: list the group, never retry it.
				return &RelocateResult{Skipped: append(slices.Clone(planned), RelocateSkip{ID: winnerID, Reason: me.Code})}, false, nil
			case MoveCodePolicyNotFound:
				// The destination's default was deleted after it was
				// ensured: the next call ensures it again.
				reason = MoveCodeIdentityChanged
			}
			if reason != "" {
				skipped := append(slices.Clone(planned), RelocateSkip{ID: winnerID, Reason: reason})
				return &RelocateResult{Skipped: skipped}, true, nil
			}
		}
		return nil, false, err
	}
	return out, false, nil
}

// Reasons recorded on an identity.superseded audit row.
const (
	// supersededAdoptedElsewhere: a row of the agent is adopted (it was
	// adopted at some point, or is pending, active, suspended or expired).
	supersededAdoptedElsewhere = "adopted_elsewhere"
	// supersededDismissedElsewhere: the only other rows of the agent were
	// dismissed (deactivated) without ever being adopted; a dismissal holds
	// across the account (ADR 0009 Amendment 2, decision 7).
	supersededDismissedElsewhere = "dismissed_elsewhere"
)

type supersededRow struct {
	row     *domain.Identity
	adopted []string
	reason  string
}

// supersedeReason names why rows shadow a discovered row: adopted when any
// of them was ever adopted, else dismissed.
func supersedeReason(shadowing []*domain.Identity) string {
	for _, row := range shadowing {
		if row.AdoptedAt != nil || row.Status != domain.IdentityStatusDeactivated {
			return supersededAdoptedElsewhere
		}
	}
	return supersededDismissedElsewhere
}

type relocationPlan struct {
	supersede []supersededRow
	winner    *domain.Identity
	losers    []*domain.Identity
	skipped   []RelocateSkip
}

// planRelocation decides what relocating one external_id group into dest
// does. rows are every identity of the account with that external_id, locked.
func (s *IdentityService) planRelocation(ctx context.Context, rows []*domain.Identity, dest string) (*relocationPlan, error) {
	plan := &relocationPlan{}
	var candidates, outside []*domain.Identity
	destBlocked := false
	for _, row := range rows {
		if row.Status != domain.IdentityStatusDiscovered {
			if row.ProjectID == dest {
				destBlocked = true
			}
			continue
		}
		if row.ProjectID == dest {
			candidates = append(candidates, row)
			continue
		}
		var adopted []string
		var shadowing []*domain.Identity
		for _, other := range rows {
			if other.Status != domain.IdentityStatusDiscovered && other.Origin == row.Origin {
				adopted = append(adopted, other.ID)
				shadowing = append(shadowing, other)
			}
		}
		movable, reason, err := s.relocatable(ctx, row)
		if err != nil {
			return nil, err
		}
		if !movable {
			plan.skipped = append(plan.skipped, RelocateSkip{ID: row.ID, Reason: reason})
			continue
		}
		if len(adopted) > 0 {
			plan.supersede = append(plan.supersede, supersededRow{row: row, adopted: adopted, reason: supersedeReason(shadowing)})
			continue
		}
		outside = append(outside, row)
	}
	if len(outside) == 0 {
		return plan, nil
	}
	skipAll := func(reason string) *relocationPlan {
		for _, row := range outside {
			plan.skipped = append(plan.skipped, RelocateSkip{ID: row.ID, Reason: reason})
		}
		return plan
	}
	if destBlocked {
		// dest holds a governed identity with this external_id, so no
		// discovered row of it can land there.
		return skipAll(MoveCodeExternalIDTaken), nil
	}
	// A discovered row already in dest takes part in the choice of winner.
	// If it loses it is merged (deleted), which it must allow, or dest keeps
	// its external_id and nothing of the group can land there.
	inDest := candidates
	candidates = append(slices.Clone(inDest), outside...)
	// Rows of different origins that share the external_id are different
	// agents: they are never merged into one. dest holds one row per
	// external_id whatever its origin, so such a group cannot land there
	// and is skipped whole.
	for _, row := range candidates[1:] {
		if row.Origin != candidates[0].Origin {
			return skipAll(MoveCodeExternalIDTaken), nil
		}
	}
	winner := discoveredWinner(candidates)
	if IsApprovalChannel(winner) {
		// Nothing is merged into an approval channel: the group stays.
		return skipAll(MoveCodeIdentityIsApprovalChannel), nil
	}
	for _, row := range inDest {
		if row == winner {
			continue
		}
		ok, reason, err := s.relocatable(ctx, row)
		if err != nil {
			return nil, err
		}
		if !ok {
			// An approval channel in dest says so; any other row that
			// cannot be merged keeps dest's external_id taken.
			if reason != MoveCodeIdentityIsApprovalChannel {
				reason = MoveCodeExternalIDTaken
			}
			return skipAll(reason), nil
		}
	}
	plan.winner = winner
	for _, row := range candidates {
		if row != winner {
			plan.losers = append(plan.losers, row)
		}
	}
	// Merged in the merge rule's order, so a winner without a source_id
	// takes its most recently refreshed loser's, as migration 080 does.
	slices.SortFunc(plan.losers, func(a, b *domain.Identity) int {
		if discoveredBeats(a, b) {
			return -1
		}
		if discoveredBeats(b, a) {
			return 1
		}
		return 0
	})
	return plan, nil
}

// relocatable reports whether a discovered row outside the destination may
// be moved, merged or superseded, and the skip reason when not.
func (s *IdentityService) relocatable(ctx context.Context, row *domain.Identity) (bool, string, error) {
	holds, err := s.repo.HoldsCredential(ctx, row.ID)
	if err != nil {
		return false, "", err
	}
	if holds {
		return false, MoveCodeIdentityHasCredentials, nil
	}
	related, err := s.repo.HasRelatives(ctx, row)
	if err != nil {
		return false, "", err
	}
	if related {
		return false, MoveCodeIdentityHasRelatives, nil
	}
	enabled, err := s.repo.HasEnabledBinding(ctx, row.ID)
	if err != nil {
		return false, "", err
	}
	if enabled {
		return false, MoveCodeIdentityHasEnabledBind, nil
	}
	if IsApprovalChannel(row) {
		return false, MoveCodeIdentityIsApprovalChannel, nil
	}
	return true, "", nil
}

// discoveredWinner picks the row a group of discovered rows is merged into
// (migration 080's rule): the most recently refreshed (updated_at), then the
// oldest (created_at), then the lowest id.
func discoveredWinner(rows []*domain.Identity) *domain.Identity {
	var winner *domain.Identity
	for _, row := range rows {
		if winner == nil || discoveredBeats(row, winner) {
			winner = row
		}
	}
	return winner
}

func discoveredBeats(a, b *domain.Identity) bool {
	if !a.UpdatedAt.Equal(b.UpdatedAt) {
		return a.UpdatedAt.After(b.UpdatedAt)
	}
	if !a.CreatedAt.Equal(b.CreatedAt) {
		return a.CreatedAt.Before(b.CreatedAt)
	}
	return compareUUID(a.ID, b.ID) < 0
}

// compareUUID orders two ids as PostgreSQL orders uuid values: by their
// bytes, which for the canonical lowercase text form is the text order.
func compareUUID(a, b string) int {
	return strings.Compare(strings.ToLower(a), strings.ToLower(b))
}

// ── Locate ───────────────────────────────────────────────────────────────────

// MaxLocateExternalIDs caps the external_ids, or the source_ids, of one
// locate.
const MaxLocateExternalIDs = 1000

// LocateDiscovered finds an agent's rows across the account, in one of two
// modes (exactly one of externalIDs and sourceIDs is set):
//
//   - by external id: every identity of the account with origin and one of
//     externalIDs, in any project and status: where each agent lives.
//   - by source: every adopted identity of the account with origin whose
//     source_id is one of sourceIDs, in any project: status pending, active
//     or suspended, or any status with adopted_at set (never a discovered
//     one). Discovery uses it to find the agents a connector's source no
//     longer lists, which it suspends (ADR 0042 D9).
func (s *IdentityService) LocateDiscovered(ctx context.Context, accountID string, origin domain.Origin, externalIDs, sourceIDs []string) ([]postgres.LocatedIdentity, error) {
	if err := refuseMoveByCallerIdentity(ctx); err != nil {
		return nil, err
	}
	if !origin.IsExternal() || !domain.ValidOrigin(string(origin)) {
		return nil, moveInvalid("origin must be an external ecosystem identifier (e.g. okta, entra)")
	}
	switch {
	case len(externalIDs) > 0 && len(sourceIDs) > 0:
		return nil, moveInvalid("name either external_ids or source_ids, not both")
	case len(sourceIDs) > 0:
		if len(sourceIDs) > MaxLocateExternalIDs {
			return nil, moveInvalid("source_ids must name between 1 and %d ids", MaxLocateExternalIDs)
		}
		return s.repo.LocateAdoptedBySource(ctx, accountID, origin, sourceIDs)
	}
	if len(externalIDs) == 0 || len(externalIDs) > MaxLocateExternalIDs {
		return nil, moveInvalid("external_ids (or source_ids) must name between 1 and %d ids", MaxLocateExternalIDs)
	}
	return s.repo.LocateByOriginExternalIDs(ctx, accountID, origin, externalIDs)
}

// ── Standing adoption across projects (Amendment 2 (g)) ──────────────────────

// moveForStandingAdoption moves a discovered identity, locked by the caller
// in its transaction, into target before an adopt row's standing mapping
// adopts it there: the move adopt-into-project makes, WIMSE URI rebuilt and
// target's default policy (the adoption then assigns the row's policy when
// it names one), with an identity.adopted audit row naming both projects.
// The caller ensured target's default policy before the transaction. An
// identity that cannot move is a first-contact outcome, and nothing is
// written: one holding a credential or with relatives is "other_project",
// and one whose external_id target already holds is "external_id_taken".
func (s *IdentityService) moveForStandingAdoption(ctx context.Context, identity *domain.Identity, target string) (*domain.Identity, firstContactOutcome, error) {
	holds, err := s.repo.HoldsCredential(ctx, identity.ID)
	if err != nil {
		return nil, "", err
	}
	related, err := s.repo.HasRelatives(ctx, identity)
	if err != nil {
		return nil, "", err
	}
	if holds || related {
		return nil, firstContactOtherProject, nil
	}
	if _, err := s.repo.GetByExternalID(ctx, identity.ExternalID, identity.AccountID, target); err == nil {
		return nil, firstContactExternalIDTaken, nil
	} else if !errors.Is(err, sql.ErrNoRows) {
		return nil, "", err
	}
	policy, err := s.policySvc.EnsureDefaultPolicy(ctx, identity.AccountID, target)
	if err != nil {
		return nil, "", err
	}
	from := identity.ProjectID
	next := *identity
	if err := s.placeInProject(&next, target); err != nil {
		return nil, "", err
	}
	next.CredentialPolicyID = policy.ID
	next.UpdatedAt = time.Now()
	if err := s.repo.MoveIdentity(ctx, &next, from, domain.IdentityStatusDiscovered); err != nil {
		switch {
		case isDuplicateKeyError(err):
			// Taken since it was read: ends the transaction, which arrive
			// reports as external_id_taken.
			return nil, "", errFirstContactTaken
		case isCredentialPolicyGoneError(err):
			// The default was deleted since it was ensured: ends the
			// transaction, which arrive reports as row_changed; the next
			// arrival ensures it again.
			return nil, "", errFirstContactPolicyGone
		}
		return nil, "", treeStoreError(err)
	}
	if err := s.repo.InsertIdentityAudit(ctx, &next, target, postgres.AuditActionIdentityAdopted, map[string]any{
		"from_project_id": from,
		"to_project_id":   target,
		"reason":          "standing_adoption",
	}); err != nil {
		return nil, "", err
	}
	return &next, "", nil
}
