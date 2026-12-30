package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
)

// CredentialRepository handles database operations for issued credentials.
type CredentialRepository struct {
	db *bun.DB
}

// NewCredentialRepository creates a new CredentialRepository.
func NewCredentialRepository(db *bun.DB) *CredentialRepository {
	return &CredentialRepository{db: db}
}

// Create inserts a new issued credential. Participates in a caller-provided
// transaction via postgres.WithTx(ctx, tx); falls through to a single
// auto-commit insert otherwise.
//
// A child (parent_jti set) is inserted under a FOR SHARE lock on its
// parent's row, and refused with domain.ErrParentRevoked if the parent is
// revoked. A revocation of the parent then either commits first (the child
// is refused) or waits on the lock until the child commits, and its cascade
// sweeps the child up (revoke_credential_cascade, migration 092). A parent
// with no row is not locked, as before.
func (r *CredentialRepository) Create(ctx context.Context, cred *domain.IssuedCredential) error {
	insert := func(ctx context.Context, db bun.IDB) error {
		if cred.ParentJTI != "" {
			var revoked bool
			err := db.NewSelect().Table("issued_credentials").Column("is_revoked").
				Where("jti = ?", cred.ParentJTI).For("SHARE").Scan(ctx, &revoked)
			switch {
			case errors.Is(err, sql.ErrNoRows):
			case err != nil:
				return fmt.Errorf("failed to lock the parent credential: %w", err)
			case revoked:
				return domain.ErrParentRevoked
			}
		}
		if _, err := db.NewInsert().Model(cred).Exec(ctx); err != nil {
			return fmt.Errorf("failed to create credential: %w", err)
		}
		return nil
	}
	if tx, ok := txFromContext(ctx); ok {
		return insert(ctx, tx)
	}
	if cred.ParentJTI == "" {
		return insert(ctx, r.db)
	}
	// The lock lasts only as long as its transaction: one for the insert.
	return r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error { return insert(ctx, tx) })
}

// GetByID retrieves a credential by its UUID.
func (r *CredentialRepository) GetByID(ctx context.Context, id, accountID, projectID string) (*domain.IssuedCredential, error) {
	cred := &domain.IssuedCredential{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(cred).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get credential: %w", err)
	}
	return cred, nil
}

// GetByJTI retrieves a credential by its JWT ID (jti claim).
func (r *CredentialRepository) GetByJTI(ctx context.Context, jti string) (*domain.IssuedCredential, error) {
	cred := &domain.IssuedCredential{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(cred).
		Where("jti = ?", jti).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get credential by jti: %w", err)
	}
	return cred, nil
}

// ListByIdentity returns all credentials for a given identity.
func (r *CredentialRepository) ListByIdentity(ctx context.Context, identityID, accountID, projectID string) ([]*domain.IssuedCredential, error) {
	var creds []*domain.IssuedCredential
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(&creds).
		Where("identity_id = ?", identityID).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		OrderExpr("issued_at DESC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list credentials: %w", err)
	}
	return creds, nil
}

// ListByMissionID returns every credential in the delegation tree for the
// given mission_id, ordered root → leaves (delegation_depth ASC, then
// issued_at ASC for ties at the same depth). Issue #81. The partial
// index added in migration 017 makes this an indexed equality lookup.
func (r *CredentialRepository) ListByMissionID(ctx context.Context, missionID, accountID, projectID string) ([]*domain.IssuedCredential, error) {
	var creds []*domain.IssuedCredential
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(&creds).
		Where("mission_id = ?", missionID).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		OrderExpr("delegation_depth ASC, issued_at ASC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list credentials by mission: %w", err)
	}
	return creds, nil
}

// RevokedCredential is the minimal projection of a credential affected by a
// cascade revocation, returned by the revoke functions so the service layer can
// emit one RevocationNotifier event per affected JTI without a follow-up query.
// IdentityID is nullable because delegated descendants may not carry an
// identity_id, and the synthetic external-principal carrier has none.
type RevokedCredential struct {
	JTI        string    `bun:"jti"`
	IdentityID *string   `bun:"identity_id"`
	AccountID  string    `bun:"account_id"`
	ProjectID  string    `bun:"project_id"`
	ExpiresAt  time.Time `bun:"expires_at"`
	RevokedAt  time.Time `bun:"-"`
}

// RevokeAllActiveForIdentity revokes all non-expired, non-revoked credentials for an
// identity and cascades the revocation to every downstream delegated credential in the
// parent_jti chain (RFC 8693 token_exchange descendants), regardless of which identity
// issued those child tokens. Implemented via the revoke_credentials_cascade DB function
// (migration 007, evolved to RETURNS TABLE in migration 029) which executes the full
// subtree update atomically in one statement and returns the affected rows.
//
// Returns the affected credentials (root + descendants), one entry per revoked
// JTI, each stamped with the cascade's revoked_at timestamp. len(result) is the
// total number of credentials revoked.
func (r *CredentialRepository) RevokeAllActiveForIdentity(ctx context.Context, identityID, reason string) ([]RevokedCredential, error) {
	now := time.Now()
	var rows []RevokedCredential
	db := dbOrTx(ctx, r.db)
	if err := db.NewRaw(
		"SELECT jti, identity_id, account_id, project_id, expires_at FROM revoke_credentials_cascade(?, ?, ?)",
		identityID, now, reason,
	).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("failed to cascade-revoke credentials for identity %s: %w", identityID, err)
	}
	for i := range rows {
		rows[i].RevokedAt = now
	}
	return rows, nil
}

// RevokeAllActiveForOwner revokes every non-expired, non-revoked credential
// belonging to an identity owned by ownerUserID within accountID, and cascades
// to every downstream delegated credential in the parent_jti chain. This is the
// primitive for human offboarding: deactivating a person revokes every agent
// that person owns (and their sub-agents) at once. Implemented via the
// revoke_credentials_by_owner DB function (migration 041), which mirrors the
// identity cascade's atomic single-statement update and returned-row semantics.
//
// Scoped by (ownerUserID, accountID) for tenant safety. Returns the affected
// credentials, one entry per revoked JTI, each stamped with the revoked_at
// timestamp; len(result) is the total number revoked.
func (r *CredentialRepository) RevokeAllActiveForOwner(ctx context.Context, ownerUserID, accountID, reason string) ([]RevokedCredential, error) {
	now := time.Now()
	var rows []RevokedCredential
	db := dbOrTx(ctx, r.db)
	if err := db.NewRaw(
		"SELECT jti, identity_id, account_id, project_id, expires_at FROM revoke_credentials_by_owner(?, ?, ?, ?)",
		ownerUserID, accountID, now, reason,
	).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("failed to cascade-revoke credentials for owner %s in account %s: %w", ownerUserID, accountID, err)
	}
	for i := range rows {
		rows[i].RevokedAt = now
	}
	return rows, nil
}

// RevokeAllActiveForPrincipal revokes every non-expired, non-revoked credential
// whose PRINCIPAL is (principalIss, principalSub) within accountID, and cascades
// to every downstream delegated credential in the parent_jti chain. Implemented
// via the revoke_credentials_by_principal DB function (migration 073).
//
// This is NOT RevokeAllActiveForOwner with different arguments, and the two are
// not interchangeable. Owner revocation anchors on identities.owner_user_id —
// the human who OWNS an agent. This anchors on the credential's `sub` — the
// human a chain is ACTING FOR. A chain rooted in a person's own session has
// that person as its principal and no owning identity, so owner revocation
// misses it entirely. Offboarding needs both.
//
// The issuer is load-bearing: two IdPs' "alice" are different people. A caller
// that cannot name the issuer must not reach this method.
//
// Credentials written before migration 048 carry NULL principal columns and are
// unreachable here by construction. Owner revocation still covers them.
//
// Returns the affected credentials, one entry per revoked JTI, each stamped with
// the revoked_at timestamp; len(result) is the total number revoked.
func (r *CredentialRepository) RevokeAllActiveForPrincipal(
	ctx context.Context, accountID, principalIss, principalSub, reason string,
) ([]RevokedCredential, error) {
	now := time.Now()
	var rows []RevokedCredential
	db := dbOrTx(ctx, r.db)
	if err := db.NewRaw(
		"SELECT jti, identity_id, account_id, project_id, expires_at FROM revoke_credentials_by_principal(?, ?, ?, ?, ?)",
		accountID, principalIss, principalSub, now, reason,
	).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf(
			"failed to cascade-revoke credentials for principal %s in account %s: %w",
			principalSub, accountID, err)
	}
	for i := range rows {
		rows[i].RevokedAt = now
	}
	return rows, nil
}

// RevokeAllActiveForAPIKey revokes every non-expired, non-revoked credential
// issued from an API key in accountID, and cascades to every credential
// delegated from them (revoke_credentials_by_api_key, migration 103). Returns
// the affected credentials, one entry per revoked JTI.
func (r *CredentialRepository) RevokeAllActiveForAPIKey(ctx context.Context, apiKeyID, accountID, reason string) ([]RevokedCredential, error) {
	now := time.Now()
	var rows []RevokedCredential
	if err := dbOrTx(ctx, r.db).NewRaw(
		"SELECT jti, identity_id, account_id, project_id, expires_at FROM revoke_credentials_by_api_key(?, ?, ?, ?)",
		apiKeyID, accountID, now, reason,
	).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("failed to cascade-revoke credentials for API key %s: %w", apiKeyID, err)
	}
	for i := range rows {
		rows[i].RevokedAt = now
	}
	return rows, nil
}

// ListPrincipalIssuersForSubject returns the distinct principal_iss values that
// live credentials carry for principalSub within accountID.
//
// It exists because one person can hold chains under MORE THAN ONE issuer.
// resolvePrincipal (service/credential.go) gives a user subject the upstream
// IdP's issuer when the grant is federated, and ZeroID's own issuer when ZeroID
// resolved the user locally. So a person who signs in through Okta for some
// sessions and locally for others has two issuers, and revoking only one leaves
// the other alive. Offboarding has to enumerate rather than assume.
//
// Only live rows are considered: a revoked or expired credential cannot be
// revoked again, so an issuer that appears only on dead rows is not returned.
func (r *CredentialRepository) ListPrincipalIssuersForSubject(
	ctx context.Context, accountID, principalSub string,
) ([]string, error) {
	var issuers []string
	db := dbOrTx(ctx, r.db)
	if err := db.NewSelect().
		Model((*domain.IssuedCredential)(nil)).
		ColumnExpr("DISTINCT principal_iss").
		Where("account_id = ?", accountID).
		Where("principal_sub = ?", principalSub).
		Where("principal_iss IS NOT NULL").
		Where("is_revoked = FALSE").
		Where("expires_at > ?", time.Now()).
		Scan(ctx, &issuers); err != nil {
		return nil, fmt.Errorf(
			"failed to list principal issuers for subject in account %s: %w", accountID, err)
	}

	return issuers, nil
}

// Revoke marks a credential as revoked and cascades the revocation to every
// downstream delegated credential in the parent_jti chain (RFC 8693 descendants).
// account_id and project_id are enforced on the anchor as tenant-safety guards.
// Implemented via the revoke_credential_cascade DB function (migration 007,
// evolved to RETURNS TABLE in migration 029).
//
// Returns the affected credentials (the token itself + descendants), one entry
// per revoked JTI, each stamped with the cascade's revoked_at timestamp.
// ListActiveLongLivedUserAccessTokenIDs returns the ids of a tenant's active
// authorization_code and refresh_token access tokens whose lifetime exceeds
// maxTTLSeconds. Those grants always mint for a person, so these are the
// long-lived user-subject roots the rfc8693 profile switch revokes (D14).
func (r *CredentialRepository) ListActiveLongLivedUserAccessTokenIDs(ctx context.Context, accountID, projectID string, maxTTLSeconds int) ([]string, error) {
	var ids []string
	err := dbOrTx(ctx, r.db).NewSelect().
		Model((*domain.IssuedCredential)(nil)).
		Column("id").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("grant_type IN (?)", bun.List([]string{string(domain.GrantTypeAuthorizationCode), string(domain.GrantTypeRefreshToken)})).
		Where("ttl_seconds > ?", maxTTLSeconds).
		Where("is_revoked = FALSE").
		Where("expires_at > NOW()").
		Scan(ctx, &ids)
	if err != nil {
		return nil, fmt.Errorf("failed to list long-lived user access tokens: %w", err)
	}
	return ids, nil
}

// RefreshFamilyCredential identifies one active access token issued under a
// refresh-token family, with the tenant scalars the revoke cascade guards on.
type RefreshFamilyCredential struct {
	ID        string `bun:"id"`
	AccountID string `bun:"account_id"`
	ProjectID string `bun:"project_id"`
}

// ListActiveByRefreshFamily returns the active (not revoked, not expired)
// access tokens issued under the given refresh-token family. Backed by the
// partial index idx_issued_credentials_refresh_family_id (migration 055).
func (r *CredentialRepository) ListActiveByRefreshFamily(ctx context.Context, familyID string) ([]RefreshFamilyCredential, error) {
	var rows []RefreshFamilyCredential
	err := dbOrTx(ctx, r.db).NewSelect().
		Model((*domain.IssuedCredential)(nil)).
		Column("id", "account_id", "project_id").
		Where("refresh_family_id = ?", familyID).
		Where("is_revoked = FALSE").
		Where("expires_at > NOW()").
		Scan(ctx, &rows)
	if err != nil {
		return nil, fmt.Errorf("failed to list access tokens for refresh family: %w", err)
	}
	return rows, nil
}

func (r *CredentialRepository) Revoke(ctx context.Context, id, accountID, projectID, reason string) ([]RevokedCredential, error) {
	now := time.Now()
	var rows []RevokedCredential
	db := dbOrTx(ctx, r.db)
	if err := db.NewRaw(
		"SELECT jti, identity_id, account_id, project_id, expires_at FROM revoke_credential_cascade(?, ?, ?, ?, ?)",
		id, accountID, projectID, now, reason,
	).Scan(ctx, &rows); err != nil {
		return nil, fmt.Errorf("failed to cascade-revoke credential %s: %w", id, err)
	}
	for i := range rows {
		rows[i].RevokedAt = now
	}
	return rows, nil
}

// CredentialRef names a credential to revoke.
type CredentialRef struct {
	ID        string `bun:"id"`
	AccountID string `bun:"account_id"`
	ProjectID string `bun:"project_id"`
}

// LiveForIdentityInsertedBefore, LiveForOwnerInsertedBefore and
// LiveForPrincipalInsertedBefore return the credentials a bulk revocation
// selects (revoke_credentials_cascade, _by_owner, _by_principal) that are
// still live and were inserted (inserted_at, the database's clock) at or
// before t: what an issuance in flight when the revocation ran inserted
// after its walk. t is the database's time once the revocation ended (Now).
//
// An identity's also include those inserted after t while the identity is
// no longer active: an issuance that checked its status just before the
// revocation deactivated it, and inserted just after.
func (r *CredentialRepository) LiveForIdentityInsertedBefore(ctx context.Context, identityID string, t time.Time) ([]CredentialRef, error) {
	return r.liveInsertedBefore(ctx, t, "EXISTS (SELECT 1 FROM identities i WHERE i.id = ic.identity_id AND i.status <> 'active')",
		"ic.identity_id = ?", identityID)
}

func (r *CredentialRepository) LiveForOwnerInsertedBefore(ctx context.Context, ownerUserID, accountID string, t time.Time) ([]CredentialRef, error) {
	return r.liveInsertedBefore(ctx, t, "FALSE",
		"ic.identity_id IN (SELECT i.id FROM identities i WHERE i.owner_user_id = ? AND i.account_id = ?)", ownerUserID, accountID)
}

func (r *CredentialRepository) LiveForPrincipalInsertedBefore(ctx context.Context, accountID, principalIss, principalSub string, t time.Time) ([]CredentialRef, error) {
	return r.liveInsertedBefore(ctx, t, "FALSE", "ic.account_id = ? AND ic.principal_iss = ? AND ic.principal_sub = ?", accountID, principalIss, principalSub)
}

// Now is the database's clock, the one inserted_at is written by.
func (r *CredentialRepository) Now(ctx context.Context) (time.Time, error) {
	var t time.Time
	err := dbOrTx(ctx, r.db).NewRaw("SELECT clock_timestamp()").Scan(ctx, &t)
	return t, err
}

// liveInsertedBefore selects the live credentials where matches (with
// args) that were inserted at or before t, or for which orAlso (constant
// SQL) holds.
func (r *CredentialRepository) liveInsertedBefore(ctx context.Context, t time.Time, orAlso, where string, args ...any) ([]CredentialRef, error) {
	var refs []CredentialRef
	err := dbOrTx(ctx, r.db).NewSelect().TableExpr("issued_credentials AS ic").
		Column("ic.id", "ic.account_id", "ic.project_id").
		Where(where, args...).
		Where("NOT ic.is_revoked AND ic.expires_at > now()").
		Where("(ic.inserted_at <= ? OR "+orAlso+")", t).
		Scan(ctx, &refs)
	if err != nil {
		return nil, fmt.Errorf("failed to list live credentials inserted before a revocation: %w", err)
	}
	return refs, nil
}

// NextStatusListIndex allocates the next bit position in the deployment's OAuth
// Token Status List (draft-ietf-oauth-status-list). A position is never reused:
// the token names its own, and a verifier keeps reading that bit for as long as
// the token lives.
func (r *CredentialRepository) NextStatusListIndex(ctx context.Context) (int64, error) {
	var idx int64
	if err := dbOrTx(ctx, r.db).QueryRowContext(ctx,
		"SELECT nextval('credential_status_list_idx_seq')",
	).Scan(&idx); err != nil {
		return 0, fmt.Errorf("failed to allocate a status list index: %w", err)
	}

	return idx, nil
}

// StatusListBits returns the number of entries the bit array needs and the
// positions whose credential is revoked. The size comes from the highest
// position handed out, not from a row count: a position only means something
// relative to the end of the list, so gaps are expected and no scan of
// issued_credentials is needed to build the list.
func (r *CredentialRepository) StatusListBits(ctx context.Context) (int64, []int64, error) {
	db := dbOrTx(ctx, r.db)

	var maxIdx sql.NullInt64
	if err := db.QueryRowContext(ctx,
		"SELECT MAX(status_list_idx) FROM issued_credentials",
	).Scan(&maxIdx); err != nil {
		return 0, nil, fmt.Errorf("failed to read the status list size: %w", err)
	}

	if !maxIdx.Valid {
		return 0, nil, nil
	}

	// The size and the revoked positions are two reads, so a credential issued
	// and revoked between them would sit past the end of the array this build
	// describes. Bounding the second read by the first one's maximum keeps the
	// list consistent: that position is simply picked up by the next build.
	rows, err := db.QueryContext(ctx,
		"SELECT status_list_idx FROM issued_credentials WHERE is_revoked AND status_list_idx IS NOT NULL AND status_list_idx <= $1",
		maxIdx.Int64,
	)
	if err != nil {
		return 0, nil, fmt.Errorf("failed to read the revoked status list positions: %w", err)
	}
	defer rows.Close()

	var revoked []int64

	for rows.Next() {
		var idx int64
		if err := rows.Scan(&idx); err != nil {
			return 0, nil, fmt.Errorf("failed to read a revoked status list position: %w", err)
		}

		revoked = append(revoked, idx)
	}

	if err := rows.Err(); err != nil {
		return 0, nil, fmt.Errorf("failed to read the revoked status list positions: %w", err)
	}

	return maxIdx.Int64 + 1, revoked, nil
}
