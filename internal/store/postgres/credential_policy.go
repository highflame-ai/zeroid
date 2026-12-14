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
// The foreign key from service_keys.credential_policy_id (migration 006, no
// ON DELETE action) stays as the backstop: if any key still names the policy
// when its row goes, PostgreSQL refuses the delete, and Delete returns that
// error rather than succeeding.
//
// The policy is locked before the references are counted, in a transaction
// of its own when the caller has none. An issuer row's first-contact mapping
// is no foreign key, so its writer reads the policy with GetByIDForShare
// before recording it: either that writer waits for this delete and then
// finds no policy, or this delete waits for the writer and then counts its
// reference.
func (r *CredentialPolicyRepository) Delete(ctx context.Context, id, accountID, projectID string) error {
	if !hasTx(ctx) {
		return r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
			return r.Delete(WithTx(ctx, tx), id, accountID, projectID)
		})
	}
	db := dbOrTx(ctx, r.db)
	var lockedID string
	err := db.NewSelect().
		Model((*domain.CredentialPolicy)(nil)).
		Column("id").
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		For("UPDATE").
		Scan(ctx, &lockedID)
	if errors.Is(err, sql.ErrNoRows) {
		return ErrCredentialPolicyNotFound
	}
	if err != nil {
		return fmt.Errorf("failed to lock credential policy: %w", err)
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
	count, err := db.NewSelect().
		Model((*domain.APIKey)(nil)).
		Where("credential_policy_id = ?", id).
		Where("state = ?", domain.APIKeyStateActive).
		Count(ctx)
	if err != nil {
		return fmt.Errorf("failed to check policy references: %w", err)
	}
	if count > 0 {
		return fmt.Errorf("%w: referenced by %d active service key(s)", ErrCredentialPolicyInUse, count)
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

	// identities.credential_policy_id is ON DELETE SET NULL (009), and an
	// identity with no policy is governed by the tenant default policy. A
	// delete would so move every identity that names this policy onto the
	// default, which is permissive unless the tenant narrowed it: a silent
	// widening of their authority. Refuse it, as for an active service key.
	// Every status counts: a deactivated identity can be activated again, and
	// it would come back on the default. The foreign key also makes this safe
	// against a concurrent writer: an insert or update that names the policy
	// holds a key-share lock on the policy row, which the FOR UPDATE above
	// waits for, so this count sees that writer's row once it commits.
	//
	// The count is not narrowed to the policy's tenant, as the key count above
	// is not. Every identity names a policy of its own tenant (create and
	// update resolve it there), but the foreign key moves an identity in any
	// tenant onto its default if the policy goes: one elsewhere that names the
	// policy is reported here as a 409 and keeps it. A policy id belongs to
	// the caller's tenant (locked above), and only whether some identity holds
	// it is reported, never which.
	held, err := db.NewSelect().
		Model((*domain.Identity)(nil)).
		Where("credential_policy_id = ?", id).
		Count(ctx)
	if err != nil {
		return fmt.Errorf("failed to check policy references: %w", err)
	}
	if held > 0 {
		return fmt.Errorf("%w: %w: the identity policy of %d identit(ies)",
			ErrCredentialPolicyInUse, ErrCredentialPolicyIdentityReference, held)
	}

	if err := clearRevokedKeyPolicies(ctx, db, id); err != nil {
		return err
	}

	// The foreign key from service_keys (006) is the backstop. After the count
	// and the clear above no key names the policy, and none can start to while
	// the FOR UPDATE lock is held. A revoke racing this delete cannot leave
	// one either: a key the count saw active was refused there, and a revoked
	// key never becomes active again. Were a key to name the policy all the
	// same, PostgreSQL refuses this delete, and the error is returned: the
	// policy is never removed from under a key.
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
// credential_policy_id changed. Only a policy delete changes it, by clearing
// it on a revoked key.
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
