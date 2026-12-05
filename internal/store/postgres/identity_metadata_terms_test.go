package postgres

import (
	"database/sql"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"
	"github.com/uptrace/bun/driver/pgdriver"

	"github.com/highflame-ai/zeroid/domain"
)

// renderDB formats queries only; the connector never dials (nothing is run).
func renderDB(t *testing.T) *bun.DB {
	t.Helper()
	db := bun.NewDB(sql.OpenDB(pgdriver.NewConnector(pgdriver.WithDSN("postgres://u:p@127.0.0.1:1/none?sslmode=disable"))), pgdialect.New())
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func renderMetadataTerms(t *testing.T, f domain.MetadataTermFilter) string {
	t.Helper()
	var rows []*domain.Identity
	q := renderDB(t).NewSelect().Model(&rows).
		Where("account_id = ?", "acct").
		Where("project_id = ?", "proj")
	q, err := applyMetadataTerms(q, f)
	require.NoError(t, err)
	q = q.Where("status = ?", "discovered")
	return q.String()
}

// The terms form ONE parenthesised OR group between the tenant pin and the
// next filter: an unparenthesised OR would let a match escape project_id.
func TestApplyMetadataTerms_OneORGroupANDedWithTheRest(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: []domain.MetadataMatch{
		{Key: "idp_group_ids", Value: "g1"},
		{Key: "idp_group_names", Value: "eng"},
	}})
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		`(metadata @> '{"idp_group_ids":["g1"]}'::jsonb) OR (metadata @> '{"idp_group_ids":"g1"}'::jsonb) OR ` +
		`(metadata @> '{"idp_group_names":["eng"]}'::jsonb) OR (metadata @> '{"idp_group_names":"eng"}'::jsonb)` +
		`) AND (status = 'discovered')`
	assert.Contains(t, sql, want)
}

// A value is bound as a JSON document, never spliced into the SQL text.
func TestApplyMetadataTerms_ValueIsEscaped(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: []domain.MetadataMatch{{Key: "k", Value: `x'); DROP TABLE identities; --"`}}})
	assert.Contains(t, sql, `metadata @> '{"k":["x''); DROP TABLE identities; --\""]}'::jsonb`)
	assert.Contains(t, sql, `metadata @> '{"k":"x''); DROP TABLE identities; --\""}'::jsonb`)
	assert.Equal(t, 2, strings.Count(sql, "DROP TABLE"), "only the two docs carry the value, each inside one quoted literal")
}

// metadata_none is the same OR group, negated as a whole, and AND'ed after
// metadata_any.
func TestApplyMetadataTerms_NoneIsANegatedORGroup(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{
		Any:  []domain.MetadataMatch{{Key: "idp_group_ids", Value: "g1"}},
		None: []domain.MetadataMatch{{Key: "idp_group_ids", Value: "g2"}, {Key: "idp_group_names", Value: "ops"}},
	})
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		`(metadata @> '{"idp_group_ids":["g1"]}'::jsonb) OR (metadata @> '{"idp_group_ids":"g1"}'::jsonb)` +
		`) AND NOT (` +
		`(metadata @> '{"idp_group_ids":["g2"]}'::jsonb) OR (metadata @> '{"idp_group_ids":"g2"}'::jsonb) OR ` +
		`(metadata @> '{"idp_group_names":["ops"]}'::jsonb) OR (metadata @> '{"idp_group_names":"ops"}'::jsonb)` +
		`) AND (status = 'discovered')`
	assert.Contains(t, sql, want)

	noneOnly := renderMetadataTerms(t, domain.MetadataTermFilter{None: []domain.MetadataMatch{{Key: "k", Value: "v"}}})
	assert.Contains(t, noneOnly, `AND (project_id = 'proj') AND NOT ((metadata @> '{"k":["v"]}'::jsonb) OR (metadata @> '{"k":"v"}'::jsonb)) AND (status = 'discovered')`)
}

func TestApplyMetadataTerms_Rejects(t *testing.T) {
	db := renderDB(t)
	for _, f := range []domain.MetadataTermFilter{
		{Any: []domain.MetadataMatch{{Key: "", Value: "v"}}},
		{Any: []domain.MetadataMatch{{Key: "k", Value: ""}}},
		{None: []domain.MetadataMatch{{Key: "", Value: "v"}}},
		{None: []domain.MetadataMatch{{Key: "k", Value: ""}}},
	} {
		_, err := applyMetadataTerms(db.NewSelect(), f)
		require.Error(t, err)
	}

	tooMany := make([]domain.MetadataMatch, domain.MaxMetadataTermValues+1)
	for i := range tooMany {
		tooMany[i] = domain.MetadataMatch{Key: "k", Value: "v"}
	}
	_, err := applyMetadataTerms(db.NewSelect(), domain.MetadataTermFilter{Any: tooMany})
	require.ErrorIs(t, err, domain.ErrTooManyMetadataTerms)
	_, err = applyMetadataTerms(db.NewSelect(), domain.MetadataTermFilter{None: tooMany})
	require.ErrorIs(t, err, domain.ErrTooManyMetadataTerms)
}
