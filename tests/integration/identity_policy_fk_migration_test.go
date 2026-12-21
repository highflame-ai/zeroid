package integration_test

import (
	"context"
	"io/fs"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid"
)

// TestMigration090_IdentityPolicyKeyHasNoDeleteAction checks that after 090
// and 091 the foreign key from identities to credential_policies has no
// ON DELETE action and is valid, and that the down scripts, run inside a
// transaction that is rolled back, put back 009's ON DELETE SET NULL.
func TestMigration090_IdentityPolicyKeyHasNoDeleteAction(t *testing.T) {
	ctx := context.Background()
	read := func(name string) string {
		b, err := fs.ReadFile(zeroid.MigrationFiles(), name)
		require.NoError(t, err)
		return string(b)
	}
	// deleteAction is the constraint's confdeltype: 'a' is NO ACTION, 'n' is
	// SET NULL.
	constraint := func(tx bun.Tx) (deleteAction string, valid bool) {
		require.NoError(t, tx.QueryRowContext(ctx,
			`SELECT confdeltype, convalidated FROM pg_constraint
			 WHERE conname = 'identities_credential_policy_id_fkey'`).Scan(&deleteAction, &valid))
		return deleteAction, valid
	}

	tx, err := testDB.BeginTx(ctx, nil)
	require.NoError(t, err)
	defer func() { _ = tx.Rollback() }()

	action, valid := constraint(tx)
	assert.Equal(t, "a", action, "migration must be applied by the suite")
	assert.True(t, valid, "091 must validate the constraint")

	for _, name := range []string{
		"091_identity_credential_policy_fk_validate.down.sql",
		"090_identity_credential_policy_fk_no_action.down.sql",
	} {
		_, err = tx.ExecContext(ctx, read(name))
		require.NoError(t, err, name)
	}
	action, _ = constraint(tx)
	assert.Equal(t, "n", action, "down must put back ON DELETE SET NULL")

	for _, name := range []string{
		"090_identity_credential_policy_fk_no_action.up.sql",
		"091_identity_credential_policy_fk_validate.up.sql",
	} {
		_, err = tx.ExecContext(ctx, read(name))
		require.NoError(t, err, name)
	}
	action, valid = constraint(tx)
	assert.Equal(t, "a", action)
	assert.True(t, valid)
}
