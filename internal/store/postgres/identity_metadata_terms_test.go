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

// keyMatch renders metadataKeyMatchSQL for one key and its array literal.
func keyMatch(key, arrayLiteral string) string {
	k := "'" + key + "'"
	return `EXISTS (SELECT 1 FROM jsonb_array_elements(CASE jsonb_typeof(metadata -> ` + k + `) WHEN 'array' THEN metadata -> ` + k +
		` WHEN 'string' THEN jsonb_build_array(metadata -> ` + k + `) END) AS mt(v) WHERE jsonb_typeof(mt.v) = 'string' AND mt.v #>> '{}' = ANY('` +
		arrayLiteral + `'::text[]))`
}

// The terms form ONE parenthesised OR group between the tenant pin and the
// next filter (an unparenthesised OR would let a match escape project_id), with
// one check per distinct key carrying all of that key's values.
func TestApplyMetadataTerms_OneORGroupANDedWithTheRest(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: []domain.MetadataMatch{
		{Key: "idp_group_ids", Value: "g1"},
		{Key: "idp_group_names", Value: "eng"},
		{Key: "idp_group_ids", Value: "g2"},
	}})
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		`(` + keyMatch("idp_group_ids", `{"g1","g2"}`) + `) OR (` + keyMatch("idp_group_names", `{"eng"}`) + `)` +
		`) AND (status = 'discovered')`
	assert.Contains(t, sql, want)
}

// Keys and values are rendered as escaped literals, never spliced into the
// SQL text; a '?' in a value is not taken for a placeholder.
func TestApplyMetadataTerms_ValueIsEscaped(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: []domain.MetadataMatch{{Key: `k'"`, Value: `x'); DROP TABLE identities; --"\{},? é`}}})
	assert.Contains(t, sql, keyMatch(`k''"`, `{"x''); DROP TABLE identities; --\"\\{},? é"}`))
	assert.Equal(t, 1, strings.Count(sql, "DROP TABLE"), "the value appears once, inside the quoted array literal")
}

// metadata_none is the same OR group, negated as a whole, and AND'ed after
// metadata_any.
func TestApplyMetadataTerms_NoneIsANegatedORGroup(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{
		Any:  []domain.MetadataMatch{{Key: "idp_group_ids", Value: "g1"}},
		None: []domain.MetadataMatch{{Key: "idp_group_ids", Value: "g2"}, {Key: "idp_group_names", Value: "ops"}},
	})
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		`(` + keyMatch("idp_group_ids", `{"g1"}`) + `)` +
		`) AND NOT (` +
		`(` + keyMatch("idp_group_ids", `{"g2"}`) + `) OR (` + keyMatch("idp_group_names", `{"ops"}`) + `)` +
		`) AND (status = 'discovered')`
	assert.Contains(t, sql, want)

	noneOnly := renderMetadataTerms(t, domain.MetadataTermFilter{None: []domain.MetadataMatch{{Key: "k", Value: "v"}}})
	assert.Contains(t, noneOnly, `AND (project_id = 'proj') AND NOT ((`+keyMatch("k", `{"v"}`)+`)) AND (status = 'discovered')`)
}

func TestApplyMetadataTerms_Rejects(t *testing.T) {
	db := renderDB(t)
	for _, f := range []domain.MetadataTermFilter{
		{Any: []domain.MetadataMatch{{Key: "", Value: "v"}}},
		{Any: []domain.MetadataMatch{{Key: "k", Value: ""}}},
		{None: []domain.MetadataMatch{{Key: "", Value: "v"}}},
		{None: []domain.MetadataMatch{{Key: "k", Value: ""}}},
		{Any: []domain.MetadataMatch{{Key: "k", Value: "a\x00b"}}},
		{None: []domain.MetadataMatch{{Key: "k\x00", Value: "v"}}},
		{Any: []domain.MetadataMatch{{Key: "k", Value: "\xff"}}},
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
