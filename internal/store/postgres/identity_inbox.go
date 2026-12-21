package postgres

// Store support for discovered identities that live anywhere in an account
// (ADR 0009 Amendment 2): the account-wide reconcile lookup, moving an
// identity between projects, merging and superseding discovered rows, and
// the queries behind relocate and locate. docs/identity-lifecycle.md
// ("One discovered row per agent") describes the behaviour.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/middleware"
)

// Audit actions written by the application for the inbox operations. The
// row-level trigger records the column changes as well; these rows name the
// decision.
const (
	AuditActionIdentityAdopted    = "identity.adopted"
	AuditActionIdentityMerged     = "identity.merged"
	AuditActionIdentitySuperseded = "identity.superseded"
	// AuditActionIdentityMoved records a move that is not an adoption: a
	// relocation, or an un-adopted identity returned to a project.
	AuditActionIdentityMoved = "identity.moved"
)

// ErrMergeAcrossOrigins: MergeDiscoveredInto was asked to merge rows that
// are not the same agent (another origin, account or external_id).
var ErrMergeAcrossOrigins = errors.New("merge: the rows are not the same agent; rows of different origins are never merged")

// ErrApprovalChannelMerge: MergeDiscoveredInto or SupersedeDiscovered was
// asked to delete an approval channel (sub_type approval_channel) or merge
// into one. The callers refuse it first; this is the second line.
var ErrApprovalChannelMerge = errors.New("merge: an approval channel is never merged away, merged into or superseded")

func isApprovalChannelRow(identity *domain.Identity) bool {
	return identity.SubType == domain.SubTypeApprovalChannel
}

// RunInTx runs fn in a transaction attached to its context (WithTx). When
// ctx already carries one, fn joins it.
func (r *IdentityRepository) RunInTx(ctx context.Context, fn func(ctx context.Context) error) error {
	if hasTx(ctx) {
		return fn(ctx)
	}
	return r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		return fn(WithTx(ctx, tx))
	})
}

// ListByOriginExternalIDInAccount returns every identity of the account with
// the given origin and external_id, in any project and any status: the rows
// a discovered-identity ingest reconciles (ADR 0009 Amendment 2 (a)).
// Ordered by adopted_at (latest first, unadopted last), then created_at
// (latest first), then id.
func (r *IdentityRepository) ListByOriginExternalIDInAccount(ctx context.Context, accountID string, origin domain.Origin, externalID string) ([]*domain.Identity, error) {
	var identities []*domain.Identity
	err := dbOrTx(ctx, r.db).NewSelect().Model(&identities).
		Where("account_id = ?", accountID).
		Where("origin = ?", string(origin)).
		Where("external_id = ?", externalID).
		OrderExpr("adopted_at DESC NULLS LAST, created_at DESC, id").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list identities by origin and external_id: %w", err)
	}
	return identities, nil
}

// GetByOriginAndMetadataInAccount is GetByOriginAndMetadata across every
// project of the account: the oldest identity of the account with the given
// origin whose metadata contains doc. sql.ErrNoRows (wrapped) when there is
// none.
func (r *IdentityRepository) GetByOriginAndMetadataInAccount(ctx context.Context, accountID string, origin domain.Origin, doc map[string]any) (*domain.Identity, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to encode metadata filter: %w", err)
	}
	identity := &domain.Identity{}
	err = dbOrTx(ctx, r.db).NewSelect().Model(identity).
		Where("account_id = ?", accountID).
		Where("origin = ?", origin).
		Where("metadata @> ?::jsonb", string(raw)).
		OrderExpr("created_at, id").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by metadata: %w", err)
	}
	return identity, nil
}

// GetByIDForUpdate is GetByID holding the row's lock until the transaction
// ends. It requires a transaction.
func (r *IdentityRepository) GetByIDForUpdate(ctx context.Context, id, accountID, projectID string) (*domain.Identity, error) {
	if !hasTx(ctx) {
		return nil, errors.New("GetByIDForUpdate requires a transaction")
	}
	identity := &domain.Identity{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(identity).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		For("UPDATE").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}
	return identity, nil
}

// ListByExternalIDInAccountForUpdate returns every identity of the account
// with the given external_id, in any project, status and origin, locked
// until the transaction ends, in id order (the order every caller locks in).
// It requires a transaction.
func (r *IdentityRepository) ListByExternalIDInAccountForUpdate(ctx context.Context, accountID, externalID string) ([]*domain.Identity, error) {
	if !hasTx(ctx) {
		return nil, errors.New("ListByExternalIDInAccountForUpdate requires a transaction")
	}
	var identities []*domain.Identity
	err := dbOrTx(ctx, r.db).NewSelect().Model(&identities).
		Where("account_id = ?", accountID).
		Where("external_id = ?", externalID).
		OrderExpr("id").
		For("UPDATE").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to lock identities by external_id: %w", err)
	}
	return identities, nil
}

// holdsCredentialSQL is true when the identity ? holds a credential: an
// active service key, an unrevoked issued credential or refresh token, or an
// OAuth client. Migration 080 checks the same four.
const holdsCredentialSQL = `SELECT
	EXISTS (SELECT 1 FROM service_keys sk WHERE sk.identity_id = ?0 AND sk.state = 'active')
	OR EXISTS (SELECT 1 FROM issued_credentials ic WHERE ic.identity_id = ?0 AND NOT ic.is_revoked)
	OR EXISTS (SELECT 1 FROM refresh_tokens rt WHERE rt.identity_id = ?0 AND rt.state = 'active')
	OR EXISTS (SELECT 1 FROM oauth_clients oc WHERE oc.identity_id = ?0)`

// HoldsCredential reports whether the identity holds any credential (see
// holdsCredentialSQL). An identity that does is never moved or merged:
// moving it would change the WIMSE URI under a live token, and deleting it
// would cascade its keys and clients away.
func (r *IdentityRepository) HoldsCredential(ctx context.Context, identityID string) (bool, error) {
	var holds bool
	if err := dbOrTx(ctx, r.db).NewRaw(holdsCredentialSQL, identityID).Scan(ctx, &holds); err != nil {
		return false, fmt.Errorf("check the identity's credentials: %w", err)
	}
	return holds, nil
}

// HasEnabledBinding reports whether the identity has an enabled, live
// issuer binding: a subject that authenticates as it. A discovered identity
// never has one; one that does is never merged away (migration 080 aborts on
// it the same way).
func (r *IdentityRepository) HasEnabledBinding(ctx context.Context, identityID string) (bool, error) {
	n, err := dbOrTx(ctx, r.db).NewSelect().TableExpr("external_issuer_bindings").
		Where("identity_id = ?", identityID).
		Where("enabled").
		Where("deleted_at IS NULL").
		Limit(1).
		Count(ctx)
	if err != nil {
		return false, fmt.Errorf("check the identity's enabled bindings: %w", err)
	}
	return n > 0, nil
}

// HasRelatives reports whether the identity has a parent or any child in the
// registration tree (docs/identity-tree.md). A tree lives in one project (a
// child is registered in its parent's account and project), so children are
// looked up there, by idx_identities_parent, and an identity with relatives
// is never moved.
func (r *IdentityRepository) HasRelatives(ctx context.Context, identity *domain.Identity) (bool, error) {
	if identity.ParentIdentityID != "" {
		return true, nil
	}
	n, err := dbOrTx(ctx, r.db).NewSelect().TableExpr("identities").
		Where("account_id = ?", identity.AccountID).
		Where("project_id = ?", identity.ProjectID).
		Where("parent_identity_id = ?", identity.ID).
		Limit(1).
		Count(ctx)
	if err != nil {
		return false, fmt.Errorf("check the identity's children: %w", err)
	}
	return n > 0, nil
}

// MoveIdentity writes every column of identity except cascade_pending_at,
// provided the row is still in fromProjectID with priorStatus. identity
// carries the new project_id (and the WIMSE URI built for it). It returns
// ErrIdentityChanged when the row moved or changed status first. A unique
// violation (the target already holds the external_id, or a discovered row
// of the same agent) is returned as the driver's error.
func (r *IdentityRepository) MoveIdentity(ctx context.Context, identity *domain.Identity, fromProjectID string, priorStatus domain.IdentityStatus) error {
	if priorStatus == "" || fromProjectID == "" {
		return errors.New("failed to move identity: the prior project and status are required")
	}
	identity.ModifiedBy = middleware.GetCallerName(ctx)
	res, err := dbOrTx(ctx, r.db).NewUpdate().Model(identity).ExcludeColumn("cascade_pending_at").
		Where("id = ? AND account_id = ? AND project_id = ?", identity.ID, identity.AccountID, fromProjectID).
		Where("status = ?", string(priorStatus)).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to move identity: %w", err)
	}
	if n, err := res.RowsAffected(); err != nil {
		return fmt.Errorf("failed to move identity: %w", err)
	} else if n == 0 {
		return ErrIdentityChanged
	}
	return nil
}

// InsertIdentityAudit writes one identity_audit_logs row for an identity,
// attributed to the caller on ctx. data is stored as new_data.
func (r *IdentityRepository) InsertIdentityAudit(ctx context.Context, identity *domain.Identity, projectID, action string, data map[string]any) error {
	raw, err := json.Marshal(data)
	if err != nil {
		return fmt.Errorf("encode audit data: %w", err)
	}
	caller := middleware.GetCallerName(ctx)
	if len(caller) > 255 {
		caller = caller[:255]
	}
	_, err = dbOrTx(ctx, r.db).NewRaw(`INSERT INTO identity_audit_logs (
		account_id, project_id, caller_user_id, identity_id, table_name, action, status, new_data, created_at
	) VALUES (?, ?, ?, ?, 'identities', ?, 'SUCCESS', ?::jsonb, ?)`,
		identity.AccountID, projectID, caller, identity.ID, action, string(raw), time.Now()).Exec(ctx)
	if err != nil {
		return fmt.Errorf("write %s audit row: %w", action, err)
	}
	return nil
}

// MergeDiscoveredInto merges the discovered identity loser into winner, in
// the caller's transaction (migration 080 applies the same rule in SQL):
// loser's live bindings are re-pointed to winner where winner has none for
// the same (issuer_id, subject_key) and deleted where it has, one
// identity.merged audit row names winner (winner.ProjectID is the project
// the winner ends in, so the caller places it first) plus auditExtra, and
// loser is deleted (the trigger audits the delete). A winner without a
// source_id takes the loser's, in memory: the caller writes the winner's
// row. Rows of different origins are different agents and are never merged
// (ErrMergeAcrossOrigins), and an approval channel on either side is never
// merged (ErrApprovalChannelMerge). The caller has locked both rows and
// checked that loser holds no credential and neither is an approval channel.
func (r *IdentityRepository) MergeDiscoveredInto(ctx context.Context, winner, loser *domain.Identity, reason string, auditExtra map[string]any) error {
	if !hasTx(ctx) {
		return errors.New("MergeDiscoveredInto requires a transaction")
	}
	if loser.Origin != winner.Origin || loser.AccountID != winner.AccountID || loser.ExternalID != winner.ExternalID {
		return ErrMergeAcrossOrigins
	}
	if isApprovalChannelRow(winner) || isApprovalChannelRow(loser) {
		return ErrApprovalChannelMerge
	}
	db := dbOrTx(ctx, r.db)
	actor := middleware.GetCallerName(ctx)
	// The binding audit trigger reads the actor from the transaction
	// (migration 056); without it a deleted binding names its last editor.
	if actor != "" {
		if _, err := db.ExecContext(ctx, "SELECT set_config('zeroid.audit_actor', ?, true)", actor); err != nil {
			return fmt.Errorf("merge: set the audit actor: %w", err)
		}
	}
	if _, err := db.NewRaw(`DELETE FROM external_issuer_bindings b
		WHERE b.identity_id = ? AND b.deleted_at IS NULL
		  AND EXISTS (SELECT 1 FROM external_issuer_bindings w
		              WHERE w.identity_id = ? AND w.issuer_id = b.issuer_id
		                AND w.subject_key = b.subject_key AND w.deleted_at IS NULL)`,
		loser.ID, winner.ID).Exec(ctx); err != nil {
		return fmt.Errorf("merge: delete bindings the winner already has: %w", err)
	}
	if _, err := db.NewRaw(`UPDATE external_issuer_bindings
		SET identity_id = ?, updated_by = ?, updated_at = now()
		WHERE identity_id = ? AND deleted_at IS NULL`,
		winner.ID, actor, loser.ID).Exec(ctx); err != nil {
		return fmt.Errorf("merge: re-point bindings: %w", err)
	}
	if winner.SourceID == "" && loser.SourceID != "" {
		// The winner takes the connector that listed the loser, so source
		// sweeps and locate by source still find the agent. The caller
		// writes the winner's row.
		winner.SourceID = loser.SourceID
	}
	if err := r.InsertIdentityAudit(ctx, loser, loser.ProjectID, AuditActionIdentityMerged, withAuditExtra(map[string]any{
		"merged_into":       winner.ID,
		"winner_project_id": winner.ProjectID,
		"reason":            reason,
	}, auditExtra)); err != nil {
		return err
	}
	if err := r.Delete(ctx, loser.ID, loser.AccountID, loser.ProjectID); err != nil {
		return fmt.Errorf("merge: delete the merged identity: %w", err)
	}
	return nil
}

// withAuditExtra adds extra's keys to data, never replacing one data has.
func withAuditExtra(data, extra map[string]any) map[string]any {
	for k, v := range extra {
		if _, taken := data[k]; !taken {
			data[k] = v
		}
	}
	return data
}

// SupersedeDiscovered deletes a still-discovered identity whose agent is
// already governed elsewhere in the account (adoptedIDs: adopted, or
// dismissed), in the caller's transaction, with an identity.superseded audit
// row naming them, reason and auditExtra. Its bindings, all disabled, go with
// it (ON DELETE CASCADE). An approval channel is never superseded
// (ErrApprovalChannelMerge).
func (r *IdentityRepository) SupersedeDiscovered(ctx context.Context, row *domain.Identity, adoptedIDs []string, reason string, auditExtra map[string]any) error {
	if !hasTx(ctx) {
		return errors.New("SupersedeDiscovered requires a transaction")
	}
	if isApprovalChannelRow(row) {
		return ErrApprovalChannelMerge
	}
	if actor := middleware.GetCallerName(ctx); actor != "" {
		if _, err := dbOrTx(ctx, r.db).ExecContext(ctx, "SELECT set_config('zeroid.audit_actor', ?, true)", actor); err != nil {
			return fmt.Errorf("supersede: set the audit actor: %w", err)
		}
	}
	if err := r.InsertIdentityAudit(ctx, row, row.ProjectID, AuditActionIdentitySuperseded, withAuditExtra(map[string]any{
		"superseded_by": adoptedIDs,
		"reason":        reason,
	}, auditExtra)); err != nil {
		return err
	}
	if err := r.Delete(ctx, row.ID, row.AccountID, row.ProjectID); err != nil {
		return fmt.Errorf("supersede: delete the discovered identity: %w", err)
	}
	return nil
}

// ListDiscoveredExternalIDsOutside returns the distinct external_ids of the
// account's discovered identities outside projectID, in order: the groups a
// relocation into projectID works through.
func (r *IdentityRepository) ListDiscoveredExternalIDsOutside(ctx context.Context, accountID, projectID string) ([]string, error) {
	var ids []string
	err := dbOrTx(ctx, r.db).NewSelect().TableExpr("identities").
		ColumnExpr("DISTINCT external_id").
		Where("account_id = ?", accountID).
		Where("project_id <> ?", projectID).
		Where("status = ?", string(domain.IdentityStatusDiscovered)).
		OrderExpr("external_id").
		Scan(ctx, &ids)
	if err != nil {
		return nil, fmt.Errorf("list discovered external_ids outside the project: %w", err)
	}
	return ids, nil
}

// LocatedIdentity is one row of a locate: where an agent lives in the account.
type LocatedIdentity struct {
	ID         string     `bun:"id"          json:"id"`
	AccountID  string     `bun:"account_id"  json:"account_id"`
	Origin     string     `bun:"origin"      json:"origin"`
	ExternalID string     `bun:"external_id" json:"external_id"`
	ProjectID  string     `bun:"project_id"  json:"project_id"`
	Status     string     `bun:"status"      json:"status"`
	SourceID   string     `bun:"source_id"   json:"source_id"`
	AdoptedAt  *time.Time `bun:"adopted_at"  json:"adopted_at"`
}

// LocateByOriginExternalIDs returns every identity of the account with the
// given origin and one of externalIDs, in any project and status.
func (r *IdentityRepository) LocateByOriginExternalIDs(ctx context.Context, accountID string, origin domain.Origin, externalIDs []string) ([]LocatedIdentity, error) {
	out := []LocatedIdentity{}
	if len(externalIDs) == 0 {
		return out, nil
	}
	err := dbOrTx(ctx, r.db).NewSelect().TableExpr("identities").
		ColumnExpr("id, account_id, origin, external_id, project_id, status, COALESCE(source_id, '') AS source_id, adopted_at").
		Where("account_id = ?", accountID).
		Where("origin = ?", string(origin)).
		Where("external_id IN (?)", bun.List(externalIDs)).
		OrderExpr("external_id, project_id, id").
		Scan(ctx, &out)
	if err != nil {
		return nil, fmt.Errorf("locate identities: %w", err)
	}
	return out, nil
}

// LocateAdoptedBySource returns every adopted identity of the account with
// the given origin whose source_id is one of sourceIDs, in any project:
// status pending, active or suspended, or any other status but discovered
// with adopted_at set. Served by idx_identities_account_origin_source
// (migration 080).
func (r *IdentityRepository) LocateAdoptedBySource(ctx context.Context, accountID string, origin domain.Origin, sourceIDs []string) ([]LocatedIdentity, error) {
	out := []LocatedIdentity{}
	if len(sourceIDs) == 0 {
		return out, nil
	}
	err := dbOrTx(ctx, r.db).NewSelect().TableExpr("identities").
		ColumnExpr("id, account_id, origin, external_id, project_id, status, COALESCE(source_id, '') AS source_id, adopted_at").
		Where("account_id = ?", accountID).
		Where("origin = ?", string(origin)).
		Where("source_id IN (?)", bun.List(sourceIDs)).
		Where("status <> ?", string(domain.IdentityStatusDiscovered)).
		Where("(status IN (?) OR adopted_at IS NOT NULL)", bun.List([]string{
			string(domain.IdentityStatusPending), string(domain.IdentityStatusActive), string(domain.IdentityStatusSuspended),
		})).
		OrderExpr("source_id, external_id, project_id, id").
		Scan(ctx, &out)
	if err != nil {
		return nil, fmt.Errorf("locate adopted identities by source: %w", err)
	}
	return out, nil
}
