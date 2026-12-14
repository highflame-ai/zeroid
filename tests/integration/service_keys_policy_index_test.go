package integration_test

import (
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
)

const serviceKeysPolicyIndex = "idx_service_keys_credential_policy_id"

// serviceKeysPolicyIndexDef returns the definition of 089's index, or "" when
// it does not exist.
func serviceKeysPolicyIndexDef(t *testing.T, ctx context.Context, db bun.IDB) string {
	t.Helper()
	var def []string
	require.NoError(t, db.NewRaw(`SELECT indexdef FROM pg_indexes
		WHERE tablename = 'service_keys' AND indexname = ?`, serviceKeysPolicyIndex).Scan(ctx, &def))
	return strings.Join(def, "")
}

// TestMigration089_PolicyDeleteFindsKeysByIndex checks the planner can answer
// each read a policy delete makes of service_keys from 089's index: the count
// of active keys, the clear of revoked keys, and the foreign key's own check
// (the query PostgreSQL's referential trigger runs when a policy row goes).
// On a near-empty table the planner prefers a sequential scan, so it is
// switched off; the delete's cost on a large table is measured in the PR.
func TestMigration089_PolicyDeleteFindsKeysByIndex(t *testing.T) {
	ctx := context.Background()
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	assert.Contains(t, serviceKeysPolicyIndexDef(t, ctx, tx),
		"(credential_policy_id) WHERE (credential_policy_id IS NOT NULL)",
		"migration must be applied by the suite")

	// idx_service_keys_active (state) could serve the count of active keys
	// too; take it away to see the new index is usable on its own.
	_, err = tx.ExecContext(ctx, "SET LOCAL enable_seqscan = off; DROP INDEX idx_service_keys_active")
	require.NoError(t, err)

	const policyID = "00000000-0000-4000-8000-000000000089"
	for name, query := range map[string]string{
		"count of active keys": `EXPLAIN SELECT count(*) FROM service_keys
			WHERE credential_policy_id = '` + policyID + `' AND state = 'active'`,
		"clear of revoked keys": `EXPLAIN UPDATE service_keys SET credential_policy_id = NULL
			WHERE credential_policy_id = '` + policyID + `' AND state <> 'active'`,
		"foreign key check": `EXPLAIN SELECT 1 FROM ONLY service_keys x
			WHERE credential_policy_id = '` + policyID + `' FOR KEY SHARE OF x`,
	} {
		var plan []string
		require.NoError(t, tx.NewRaw(query).Scan(ctx, &plan), name)
		joined := strings.Join(plan, "\n")
		assert.Contains(t, joined, serviceKeysPolicyIndex, "%s:\n%s", name, joined)
		assert.NotContains(t, joined, "Seq Scan", "%s:\n%s", name, joined)
	}
}

// TestMigration089_DownDropsTheIndex replays the down migration and the up
// again in one rolled-back transaction.
func TestMigration089_DownDropsTheIndex(t *testing.T) {
	ctx := context.Background()
	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	_, err = tx.ExecContext(ctx, readMigration(t, "089_service_keys_credential_policy_index.down.sql"))
	require.NoError(t, err)
	assert.Empty(t, serviceKeysPolicyIndexDef(t, ctx, tx), "down must drop the index")

	_, err = tx.ExecContext(ctx, readMigration(t, "089_service_keys_credential_policy_index.up.sql"))
	require.NoError(t, err, "the up migration runs again after the down")
	assert.Contains(t, serviceKeysPolicyIndexDef(t, ctx, tx), "WHERE (credential_policy_id IS NOT NULL)")
}
