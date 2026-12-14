package postgres

import (
	"context"
	"database/sql"
	"errors"
	"fmt"

	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
)

// CIMDAdmissionRepository reads and writes per-account CIMD admission
// policies. Get runs on the authorize and refresh paths for every CIMD client,
// so it is a single primary-key lookup.
type CIMDAdmissionRepository struct {
	db *bun.DB
}

// NewCIMDAdmissionRepository creates a new CIMDAdmissionRepository.
func NewCIMDAdmissionRepository(db *bun.DB) *CIMDAdmissionRepository {
	return &CIMDAdmissionRepository{db: db}
}

// Get returns the account's policy row, or (nil, nil) when the account has
// none. Absence is the normal case, meaning mode any, so it is not an error.
//
// It reads through dbOrTx, like the other repositories on the issuance path,
// so a caller holding a transaction does not take a second pool connection.
func (r *CIMDAdmissionRepository) Get(ctx context.Context, accountID string) (*domain.CIMDAdmissionPolicy, error) {
	p := &domain.CIMDAdmissionPolicy{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(p).
		Where("account_id = ?", accountID).
		Scan(ctx)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, fmt.Errorf("failed to get CIMD admission policy: %w", err)
	}
	return p, nil
}

// Upsert stores the account's policy in one statement, so two concurrent
// writes race only on the row lock. Last writer wins. p is populated with the
// stored row.
func (r *CIMDAdmissionRepository) Upsert(ctx context.Context, p *domain.CIMDAdmissionPolicy) error {
	if p.Domains == nil {
		p.Domains = []string{}
	}
	_, err := dbOrTx(ctx, r.db).NewInsert().Model(p).
		On("CONFLICT (account_id) DO UPDATE").
		Set("mode = EXCLUDED.mode").
		Set("domains = EXCLUDED.domains").
		Set("updated_by = EXCLUDED.updated_by").
		Set("updated_at = NOW()").
		Returning("*").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to upsert CIMD admission policy: %w", err)
	}
	return nil
}
