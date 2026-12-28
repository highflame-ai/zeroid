package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
)

// ErrCredentialPolicyNotFound is returned by Delete when no policy matches the
// id within the caller's tenant (including cross-tenant attempts, which are
// indistinguishable from a truly-absent policy by design).
var ErrCredentialPolicyNotFound = errors.New("credential policy not found")

// ErrCredentialPolicyInUse is returned by Delete when one or more active
// service keys, the first-contact mapping of a live issuer row, or one or more
// identities still reference the policy. The policy is left intact.
var ErrCredentialPolicyInUse = errors.New("credential policy is still referenced")

// ErrCredentialPolicyIdentityReference is returned by Delete, wrapped with
// ErrCredentialPolicyInUse, when the reference is an identity's
// credential_policy_id: the policy is that identity's own.
var ErrCredentialPolicyIdentityReference = errors.New("credential policy is the identity policy of an identity")

// ErrCredentialPolicyFirstContactReference is returned by Delete, wrapped with
// ErrCredentialPolicyInUse, when the reference is an adopt issuer row's
// first_contact_credential_policy_id: the policy the row assigns to every
// agent it adopts.
var ErrCredentialPolicyFirstContactReference = errors.New("credential policy is the first-contact credential policy of an issuer row")

// ErrCredentialPolicyApprovalChannel is returned by UpdateGuarded and Delete
// when a live approval channel depends on the policy and the caller did not
// allow such a write. The policy is left intact.
var ErrCredentialPolicyApprovalChannel = errors.New("credential policy is used by an approval channel")

// CredentialPolicyRepository handles database operations for credential policies.
//
// Every method participates in a caller-provided transaction via
// postgres.WithTx(ctx, tx), falling back to the pool otherwise (dbOrTx).
// This is load-bearing, not just hygiene: attestation verification calls
// IssueCredential INSIDE its SELECT ... FOR UPDATE transaction, and the
// policy-ceiling resolution there reads (and on first use, creates) the
// tenant's policy through this repo. When these queries grabbed a fresh
// pool connection instead of riding the tx, N concurrent verifies could
// exhaust the pool — waiters held every connection while the lock-holder
// waited for one — deadlocking until the driver's read timeout fired.
type CredentialPolicyRepository struct {
	db *bun.DB
}

// NewCredentialPolicyRepository creates a new CredentialPolicyRepository.
func NewCredentialPolicyRepository(db *bun.DB) *CredentialPolicyRepository {
	return &CredentialPolicyRepository{db: db}
}

// Create inserts a new credential policy.
func (r *CredentialPolicyRepository) Create(ctx context.Context, policy *domain.CredentialPolicy) error {
	_, err := dbOrTx(ctx, r.db).NewInsert().Model(policy).Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to create credential policy: %w", err)
	}
	return nil
}

// GetByID retrieves a credential policy by ID, scoped to tenant.
func (r *CredentialPolicyRepository) GetByID(ctx context.Context, id, accountID, projectID string) (*domain.CredentialPolicy, error) {
	policy := &domain.CredentialPolicy{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(policy).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get credential policy: %w", err)
	}
	return policy, nil
}

// GetByIDForShare is GetByID holding a share lock on the policy until the
// transaction ends. A writer that is about to record a reference to the
// policy reads it this way, so a concurrent Delete either waits for that
// writer and then sees the reference, or commits first and is seen here
// (sql.ErrNoRows, wrapped).
func (r *CredentialPolicyRepository) GetByIDForShare(ctx context.Context, id, accountID, projectID string) (*domain.CredentialPolicy, error) {
	if !hasTx(ctx) {
		return nil, errors.New("GetByIDForShare requires a transaction")
	}
	policy := &domain.CredentialPolicy{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(policy).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		For("SHARE").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get credential policy: %w", err)
	}
	return policy, nil
}

// CreateDerived inserts an auto-derived policy (source + source_key set), or does
// NOTHING if one with the same (source, source_key) already exists, reporting
// whether a row was inserted. Uses ON CONFLICT DO NOTHING so a duplicate does not
// raise an error — which would poison an enclosing transaction — making the
// service's find-or-create both race- and transaction-safe.
func (r *CredentialPolicyRepository) CreateDerived(ctx context.Context, policy *domain.CredentialPolicy) (bool, error) {
	res, err := dbOrTx(ctx, r.db).NewInsert().Model(policy).
		On("CONFLICT DO NOTHING").
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to create derived credential policy: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// GetBySourceKey retrieves the auto-derived credential policy identified by
// (source, source_key) within a tenant, or nil (no error) when none exists. Used
// for idempotent find-or-create of derived policies (a partial unique index makes
// the pair unique when source is set).
func (r *CredentialPolicyRepository) GetBySourceKey(ctx context.Context, accountID, projectID, source, sourceKey string) (*domain.CredentialPolicy, error) {
	policy := &domain.CredentialPolicy{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(policy).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("source = ?", source).
		Where("source_key = ?", sourceKey).
		Limit(1).
		Scan(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get credential policy by source key: %w", err)
	}
	return policy, nil
}

// List returns all credential policies for a tenant.
func (r *CredentialPolicyRepository) List(ctx context.Context, accountID, projectID string) ([]*domain.CredentialPolicy, error) {
	var policies []*domain.CredentialPolicy
	err := dbOrTx(ctx, r.db).NewSelect().Model(&policies).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		OrderExpr("created_at DESC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list credential policies: %w", err)
	}
	return policies, nil
}

// Update saves changes to an existing credential policy.
func (r *CredentialPolicyRepository) Update(ctx context.Context, policy *domain.CredentialPolicy) error {
	_, err := dbOrTx(ctx, r.db).NewUpdate().Model(policy).
		Where("id = ? AND account_id = ? AND project_id = ?", policy.ID, policy.AccountID, policy.ProjectID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to update credential policy: %w", err)
	}
	return nil
}

// UpdateGuarded reads the policy under a row lock, applies apply to it, and
// writes the result, in one transaction. Unless allowApprovalChannel is set,
// it refuses with ErrCredentialPolicyApprovalChannel, and writes nothing, when
// a live approval channel depends on the policy before or after the change
// (approvalChannelDependsOn): a rename can make a policy the tenant default,
// which binds every channel that names no policy, or stop it being one.
//
// The row lock also serializes the read-modify-write against a concurrent
// update of the same policy, so one update does not write back fields that
// the other changed after it read them. An error from apply is returned as is.
func (r *CredentialPolicyRepository) UpdateGuarded(ctx context.Context, id, accountID, projectID string, allowApprovalChannel bool, apply func(*domain.CredentialPolicy) error) (*domain.CredentialPolicy, error) {
	if !hasTx(ctx) {
		var out *domain.CredentialPolicy
		err := r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
			var err error
			out, err = r.UpdateGuarded(WithTx(ctx, tx), id, accountID, projectID, allowApprovalChannel, apply)
			return err
		})
		return out, err
	}
	db := dbOrTx(ctx, r.db)
	policy := &domain.CredentialPolicy{}
	err := db.NewSelect().Model(policy).
		Where("id = ? AND account_id = ? AND project_id = ?", id, accountID, projectID).
		For("UPDATE").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrCredentialPolicyNotFound
	}
	if err != nil {
		return nil, fmt.Errorf("failed to lock credential policy: %w", err)
	}
	wasDefault := policy.Name == domain.DefaultPolicyName
	if err := apply(policy); err != nil {
		return nil, err
	}
	if !allowApprovalChannel {
		used, err := approvalChannelDependsOn(ctx, db, policy, wasDefault || policy.Name == domain.DefaultPolicyName)
		if err != nil {
			return nil, err
		}
		if used {
			return nil, ErrCredentialPolicyApprovalChannel
		}
	}
	if err := r.Update(ctx, policy); err != nil {
		return nil, err
	}
	return policy, nil
}

// liveApprovalChannel reports whether identity is an approval channel that
// counts for approvalChannelDependsOn: not deactivated and not expired.
func liveApprovalChannel(identity *domain.Identity) bool {
	return identity.SubType == domain.SubTypeApprovalChannel &&
		identity.Status != domain.IdentityStatusDeactivated &&
		identity.Status != domain.IdentityStatusExpired
}

// lockChannelPolicy takes a share lock on the credential policy that identity
// depends on when the write leaves identity a live approval channel: the
// policy it names, or the tenant default when it names none. A write that
// makes an existing identity a channel, or brings a channel back, leaves
// credential_policy_id as it was, so the foreign key takes no lock on the
// policy row. Without this lock, an untrusted policy write could check for
// channels (UpdateGuarded, Delete, which hold that row FOR UPDATE), find
// none, and commit after the identity became a channel. db must be a
// transaction for the lock to last until the write commits.
func lockChannelPolicy(ctx context.Context, db bun.IDB, identity *domain.Identity) error {
	if !liveApprovalChannel(identity) {
		return nil
	}
	q := db.NewSelect().
		Model((*domain.CredentialPolicy)(nil)).
		Column("id").
		Where("account_id = ?", identity.AccountID).
		Where("project_id = ?", identity.ProjectID)
	if identity.CredentialPolicyID != "" {
		q = q.Where("id = ?", identity.CredentialPolicyID)
	} else {
		q = q.Where("name = ?", domain.DefaultPolicyName)
	}
	var ids []string
	if err := q.For("SHARE").Scan(ctx, &ids); err != nil {
		return fmt.Errorf("failed to lock the credential policy of an approval channel: %w", err)
	}
	return nil
}

// approvalChannelDependsOn reports whether a live approval channel in p's
// tenant depends on p, by the rules ZeroID uses when it issues the channel a
// token: the channel names p as its credential policy, an active API key of
// the channel names p, or, when asDefault, the channel names no policy. Pass
// asDefault when p is the tenant default (named DefaultPolicyName) before or
// after the write. It is matched by name alone, active or not, which errs
// toward refusing: activating it would bind the channel again.
//
// A channel counts until it is deactivated or expired; neither mints.
//
// A channel that starts to name p, or a key of one that does, holds a
// key-share lock on p's row (the foreign key's check), and a write that makes
// an identity a live channel takes a share lock on its policy
// (lockChannelPolicy), so the caller's FOR UPDATE on that row orders this
// check after that write commits. ZeroID
// stores the resolved policy id on every identity it creates or changes, so a
// channel that names no policy is a row from before that; it still resolves
// to the default at token time, and so it still counts here.
func approvalChannelDependsOn(ctx context.Context, db bun.IDB, p *domain.CredentialPolicy, asDefault bool) (bool, error) {
	used, err := db.NewSelect().
		TableExpr("identities AS i").
		Where("i.account_id = ?", p.AccountID).
		Where("i.project_id = ?", p.ProjectID).
		Where("i.sub_type = ?", string(domain.SubTypeApprovalChannel)).
		Where("i.status NOT IN (?)", bun.List([]string{
			string(domain.IdentityStatusDeactivated), string(domain.IdentityStatusExpired),
		})).
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			q = q.Where("i.credential_policy_id = ?", p.ID).
				WhereOr("EXISTS (SELECT 1 FROM service_keys AS k WHERE k.identity_id = i.id AND k.state = ? AND k.credential_policy_id = ?)",
					domain.APIKeyStateActive, p.ID)
			if asDefault {
				q = q.WhereOr("i.credential_policy_id IS NULL")
			}
			return q
		}).
		Exists(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to check approval channels of credential policy: %w", err)
	}
	return used, nil
}

// GetDefaultByTenant retrieves the "default" credential policy for a tenant.
// Returns nil, nil if no default policy exists.
func (r *CredentialPolicyRepository) GetDefaultByTenant(ctx context.Context, accountID, projectID string) (*domain.CredentialPolicy, error) {
	policy := &domain.CredentialPolicy{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(policy).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("name = ?", domain.DefaultPolicyName).
		Where("is_active = TRUE").
		Scan(ctx)
	if err != nil {
		return nil, nil //nolint:nilerr // not-found is expected
	}
	return policy, nil
}

// Delete removes a credential policy, scoped to tenant. It refuses to delete a
// policy that is still referenced (returns ErrCredentialPolicyInUse): by any
// active service key, in any tenant, or as the
// first_contact_credential_policy_id of a live adopt issuer row in the
// policy's tenant, the row's account and first_contact_project_id (wrapped
// with ErrCredentialPolicyFirstContactReference too), or as the
// credential_policy_id of any identity, in any tenant, whatever its status
// (wrapped with ErrCredentialPolicyIdentityReference too). A revoked key does
// not hold the policy: before the policy goes, the delete clears the
// credential_policy_id of every revoked key that names it, keeps the keys,
// and writes an UPDATE_KEY_POLICY audit row for each that names the policy
// it had (clearRevokedKeyPolicies). It reports ErrCredentialPolicyNotFound
// when no policy matches the id within the tenant.
//
// The foreign keys from service_keys.credential_policy_id (migration 006) and
// identities.credential_policy_id (090), neither with an ON DELETE action,
// stay as the backstop: if any key or identity still names the policy when
// its row goes, PostgreSQL refuses the delete, and Delete returns that error
// rather than succeeding.
//
// The policy is locked before the references are counted, in a transaction
// of its own when the caller has none. An issuer row's first-contact mapping
// is no foreign key, so its writer reads the policy with GetByIDForShare
// before recording it: either that writer waits for this delete and then
// finds no policy, or this delete waits for the writer and then counts its
// reference.
//
// Unless allowApprovalChannel is set, Delete also refuses, with
// ErrCredentialPolicyApprovalChannel, a policy that a live approval channel
// depends on (approvalChannelDependsOn). That check runs first, so a channel's
// policy is reported as the channel's rather than as merely in use.
func (r *CredentialPolicyRepository) Delete(ctx context.Context, id, accountID, projectID string, allowApprovalChannel bool) error {
	if !hasTx(ctx) {
		return r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
			return r.Delete(WithTx(ctx, tx), id, accountID, projectID, allowApprovalChannel)
		})
	}
	db := dbOrTx(ctx, r.db)
	locked := &domain.CredentialPolicy{}
	err := db.NewSelect().
		Model(locked).
		Column("id", "account_id", "project_id", "name", "is_active").
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		For("UPDATE").
		Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCredentialPolicyNotFound
	}
	if err != nil {
		return fmt.Errorf("failed to lock credential policy: %w", err)
	}
	if !allowApprovalChannel {
		used, err := approvalChannelDependsOn(ctx, db, locked, locked.Name == domain.DefaultPolicyName)
		if err != nil {
			return err
		}
		if used {
			return ErrCredentialPolicyApprovalChannel
		}
	}

	// Check whether any active service key still references this policy. Use
	// the strongly-typed Bun model (domain.APIKey is bun:"table:service_keys",
	// migration 006) rather than a string literal: the original bug was a
	// hardcoded table-name typo, and Model() makes that class of error
	// impossible.
	//
	// Only an active key holds the policy. A revoked key never authenticates
	// again (nothing un-revokes one), so the delete may clear its
	// credential_policy_id below: the key's row stays, and its audit trail
	// records the policy it had. An expired key still counts. Its row says
	// active until it is revoked, and whether it has expired is a clock
	// reading: key validation compares expires_at with the clock of the server
	// that validates the key, which need not agree with the clock here. A key
	// with no policy is bounded by its identity's policy alone, so clearing
	// the policy of a key that can still authenticate would widen it. Revoking
	// the key frees the policy.
	//
	// The count is not narrowed to the policy's tenant, and neither is the
	// clear below. Every key names a policy of its own tenant (CreateKey
	// resolves it there), but the foreign key refuses the delete while any
	// key names the policy, in whatever tenant: an active key elsewhere is
	// reported here as a 409 rather than reaching the foreign key as a
	// failure, and a revoked one is cleared rather than holding the policy
	// for good. A policy id belongs to the caller's tenant (locked above), and
	// only whether some key holds it is reported, never which.
	//
	// A key inserted concurrently that names the policy holds a key-share lock
	// on the policy row (the foreign key's check), which the FOR UPDATE above
	// waits for, so this count sees that key once its writer commits.
	// Only whether some key holds the policy matters, so the check stops at
	// the first one.
	keyHeld, err := db.NewSelect().
		Model((*domain.APIKey)(nil)).
		Where("credential_policy_id = ?", id).
		Where("state = ?", domain.APIKeyStateActive).
		Exists(ctx)
	if err != nil {
		return fmt.Errorf("failed to check policy references: %w", err)
	}
	if keyHeld {
		return fmt.Errorf("%w: referenced by an active service key", ErrCredentialPolicyInUse)
	}

	// An adopt issuer row assigns its first-contact policy to every agent it
	// adopts from now on, so the policy must outlive the mapping. Disabled
	// rows count: enabling one needs no new policy check.
	rows, err := db.NewSelect().
		Model((*domain.ExternalIssuer)(nil)).
		Where("first_contact = ?", domain.FirstContactAdopt).
		Where("first_contact_credential_policy_id = ?", id).
		Where("account_id = ?", accountID).
		Where("first_contact_project_id = ?", projectID).
		Where("deleted_at IS NULL").
		Count(ctx)
	if err != nil {
		return fmt.Errorf("failed to check policy references: %w", err)
	}
	if rows > 0 {
		return fmt.Errorf("%w: %w: named by the first-contact mapping of %d issuer row(s)",
			ErrCredentialPolicyInUse, ErrCredentialPolicyFirstContactReference, rows)
	}

	// An identity that names this policy holds it, whatever its status: a
	// deactivated identity can be activated again. The foreign key (090)
	// refuses the delete too; this check answers with a 409 rather than a
	// failure. A concurrent insert or update that names the policy holds a
	// key-share lock on the policy row (the foreign key's check), which the
	// FOR UPDATE above waits for, so this check sees that writer's row once
	// it commits.
	//
	// Not narrowed to the policy's tenant, for the reasons given at the key
	// check above.
	identityHeld, err := db.NewSelect().
		Model((*domain.Identity)(nil)).
		Where("credential_policy_id = ?", id).
		Exists(ctx)
	if err != nil {
		return fmt.Errorf("failed to check policy references: %w", err)
	}
	if identityHeld {
		return fmt.Errorf("%w: %w: the identity policy of an identity",
			ErrCredentialPolicyInUse, ErrCredentialPolicyIdentityReference)
	}

	if err := clearRevokedKeyPolicies(ctx, db, id); err != nil {
		return err
	}

	// The foreign keys from service_keys (006) and identities (090) are the
	// backstop. After the checks and the clear above no key or identity names
	// the policy, and none can start to while the FOR UPDATE lock is held. A
	// revoke racing this delete cannot leave a key either: a key the check
	// saw active was refused there, and a revoked key never becomes active
	// again. Were a key or an identity to name the policy all the same,
	// PostgreSQL refuses this delete, and the error is returned: the policy
	// is never removed from under either.
	res, err := db.NewDelete().
		Model((*domain.CredentialPolicy)(nil)).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete credential policy: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return fmt.Errorf("failed to read delete result: %w", err)
	}
	if n == 0 {
		return ErrCredentialPolicyNotFound
	}
	return nil
}

// auditActionUpdateKeyPolicy is the audit action of a key whose
// credential_policy_id changed. A policy delete changes it, by clearing it on
// a revoked key; migration 100 cleared it on each active key that the audit
// log shows stored a copy of its identity's policy.
const auditActionUpdateKeyPolicy = "UPDATE_KEY_POLICY"

// clearRevokedKeyPolicies sets credential_policy_id to NULL on every key that
// names policyID and is not active, in every tenant, and writes one
// UPDATE_KEY_POLICY audit row for each, in the key's tenant: old_data names
// the policy the key had, new_data the key as it is now, never its hash.
// Rows only ever hold 'active' or 'revoked' (expiry is not stored), so once
// Delete has counted no active key, this clears every key that names the
// policy. The rows name the transaction's audit actor (zeroid.audit_actor,
// set by Audited), as the trigger that records the policy's own delete does
// (migration 066). The caller holds the policy row FOR UPDATE.
func clearRevokedKeyPolicies(ctx context.Context, db bun.IDB, policyID string) error {
	var cleared []domain.APIKey
	if err := db.NewUpdate().
		Model(&cleared).
		Set("credential_policy_id = NULL").
		Set("updated_at = current_timestamp").
		Where("credential_policy_id = ?", policyID).
		Where("state <> ?", domain.APIKeyStateActive).
		Returning("id, account_id, project_id, identity_id, name, key_prefix, product, state").
		Scan(ctx); err != nil {
		return fmt.Errorf("failed to clear the policy of revoked keys: %w", err)
	}
	if len(cleared) == 0 {
		return nil
	}

	var actor string
	if err := db.NewSelect().
		ColumnExpr("LEFT(COALESCE(current_setting('zeroid.audit_actor', true), ''), 255)").
		Scan(ctx, &actor); err != nil {
		return fmt.Errorf("failed to read the audit actor: %w", err)
	}
	entries := make([]AuditLogEntry, 0, len(cleared))
	for _, key := range cleared {
		oldData, err := json.Marshal(map[string]any{
			"key_id":               key.ID,
			"credential_policy_id": policyID,
		})
		if err != nil {
			return fmt.Errorf("encode key policy audit data: %w", err)
		}
		newData, err := json.Marshal(map[string]any{
			"key_id":               key.ID,
			"name":                 key.Name,
			"key_prefix":           key.KeyPrefix,
			"product":              key.Product,
			"state":                key.State,
			"credential_policy_id": nil,
		})
		if err != nil {
			return fmt.Errorf("encode key policy audit data: %w", err)
		}
		entries = append(entries, AuditLogEntry{
			AccountID:  key.AccountID,
			ProjectID:  key.ProjectID,
			IdentityID: key.IdentityID,
			TableName:  "service_keys",
			Action:     auditActionUpdateKeyPolicy,
			Status:     "SUCCESS",
			UserID:     actor,
			OldData:    oldData,
			NewData:    newData,
		})
	}
	// id and created_at take the table's defaults: a new id, and the
	// transaction's start time, which the trigger-written rows record too.
	if _, err := db.NewInsert().
		Model(&entries).
		ExcludeColumn("id", "created_at").
		Exec(ctx); err != nil {
		return fmt.Errorf("failed to write the key policy audit rows: %w", err)
	}
	return nil
}

// ListExpiringSoon returns active credential policies whose expires_at falls
// within now..now+within. Used by GET /expiring-soon.
func (r *CredentialPolicyRepository) ListExpiringSoon(ctx context.Context, accountID, projectID string, now time.Time, within time.Duration) ([]*domain.CredentialPolicy, error) {
	var policies []*domain.CredentialPolicy
	if err := dbOrTx(ctx, r.db).NewSelect().Model(&policies).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("expires_at IS NOT NULL").
		Where("expires_at >= ?", now).
		Where("expires_at <= ?", now.Add(within)).
		Where("is_active = TRUE").
		Order("expires_at ASC").
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("list expiring credential policies: %w", err)
	}
	return policies, nil
}

// Audited runs fn in a transaction that names actor as the author of its
// credential policy writes, for the audit trigger (migration 066). It joins
// the caller's transaction when there is one, and then always sets the
// actor, even to "", so an actor named earlier in that transaction does not
// carry over. With no actor, the rows are recorded as ZeroID's own work.
func (r *CredentialPolicyRepository) Audited(ctx context.Context, actor string, fn func(ctx context.Context) error) error {
	setActor := func(ctx context.Context) error {
		if _, err := dbOrTx(ctx, r.db).ExecContext(ctx, "SELECT set_config('zeroid.audit_actor', ?, true)", actor); err != nil {
			return fmt.Errorf("failed to set audit actor: %w", err)
		}
		return fn(ctx)
	}

	if hasTx(ctx) {
		return setActor(ctx)
	}
	if actor == "" {
		return fn(ctx)
	}

	return r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		return setActor(WithTx(ctx, tx))
	})
}
