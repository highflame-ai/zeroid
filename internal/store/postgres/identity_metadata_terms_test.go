package postgres

import (
	"database/sql"
	"fmt"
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

// contains renders one term of a small metadata_any (metadataContainmentSQL).
func contains(scalarDoc, arrayDoc string) string {
	return `(metadata @> '` + scalarDoc + `'::jsonb OR metadata @> '` + arrayDoc + `'::jsonb)`
}

// overContainment returns terms padded with distinct "pad" key terms past
// metadataAnyContainmentMaxTerms, so metadata_any renders as set lookups.
func overContainment(terms ...domain.MetadataMatch) []domain.MetadataMatch {
	for i := 0; len(terms) <= metadataAnyContainmentMaxTerms; i++ {
		terms = append(terms, domain.MetadataMatch{Key: "pad", Value: fmt.Sprintf("p%d", i)})
	}
	return terms
}

// A small metadata_any is ONE parenthesised OR group of two GIN-indexable
// containments per term, between the tenant pin and the next filter (an
// unparenthesised OR would let a match escape project_id).
func TestApplyMetadataTerms_SmallAnyIsContainments(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: []domain.MetadataMatch{
		{Key: "idp_group_ids", Value: "g1"},
		{Key: "idp_group_names", Value: "eng"},
	}})
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		contains(`{"idp_group_ids":"g1"}`, `{"idp_group_ids":["g1"]}`) + ` OR ` +
		contains(`{"idp_group_names":"eng"}`, `{"idp_group_names":["eng"]}`) +
		`) AND (status = 'discovered')`
	assert.Contains(t, sql, want)
	assert.NotContains(t, sql, "jsonb_array_elements")

	// At the threshold it is still containments; one past it, set lookups.
	atMax := make([]domain.MetadataMatch, metadataAnyContainmentMaxTerms)
	for i := range atMax {
		atMax[i] = domain.MetadataMatch{Key: "k", Value: fmt.Sprintf("v%d", i)}
	}
	sql = renderMetadataTerms(t, domain.MetadataTermFilter{Any: atMax})
	assert.Equal(t, 2*metadataAnyContainmentMaxTerms, strings.Count(sql, "metadata @>"))
	assert.NotContains(t, sql, "jsonb_array_elements")
	sql = renderMetadataTerms(t, domain.MetadataTermFilter{Any: append(atMax, domain.MetadataMatch{Key: "k", Value: "last"})})
	assert.NotContains(t, sql, "metadata @>")
	assert.Equal(t, 1, strings.Count(sql, "jsonb_array_elements"), "one set lookup for the one key")
}

// A large metadata_any is ONE parenthesised OR group with one set lookup per
// distinct key carrying all of that key's values.
func TestApplyMetadataTerms_LargeAnyIsOneLookupPerKey(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: overContainment(
		domain.MetadataMatch{Key: "idp_group_ids", Value: "g1"},
		domain.MetadataMatch{Key: "idp_group_names", Value: "eng"},
		domain.MetadataMatch{Key: "idp_group_ids", Value: "g2"},
	)})
	pad := make([]string, 0, metadataAnyContainmentMaxTerms)
	for i := 0; i <= metadataAnyContainmentMaxTerms-3; i++ {
		pad = append(pad, fmt.Sprintf(`"p%d"`, i))
	}
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		`(` + keyMatch("idp_group_ids", `{"g1","g2"}`) + `) OR (` + keyMatch("idp_group_names", `{"eng"}`) + `) OR (` +
		keyMatch("pad", "{"+strings.Join(pad, ",")+"}") + `)` +
		`) AND (status = 'discovered')`
	assert.Contains(t, sql, want)
}

// Keys and values are rendered as escaped literals, never spliced into the
// SQL text; a '?' in a value is not taken for a placeholder. Both metadata_any
// forms and metadata_none.
func TestApplyMetadataTerms_ValueIsEscaped(t *testing.T) {
	term := domain.MetadataMatch{Key: `k'"`, Value: `x'); DROP TABLE identities; --"\{},? é`}

	sql := renderMetadataTerms(t, domain.MetadataTermFilter{Any: []domain.MetadataMatch{term}})
	assert.Contains(t, sql, contains(`{"k''\"":"x''); DROP TABLE identities; --\"\\{},? é"}`, `{"k''\"":["x''); DROP TABLE identities; --\"\\{},? é"]}`))
	assert.Equal(t, 2, strings.Count(sql, "DROP TABLE"), "the value appears only inside the two quoted documents")

	want := keyMatch(`k''"`, `{"x''); DROP TABLE identities; --\"\\{},? é"}`)
	sql = renderMetadataTerms(t, domain.MetadataTermFilter{Any: overContainment(term)})
	assert.Contains(t, sql, want)
	assert.Equal(t, 1, strings.Count(sql, "DROP TABLE"), "the value appears once, inside the quoted array literal")
	sql = renderMetadataTerms(t, domain.MetadataTermFilter{None: []domain.MetadataMatch{term}})
	assert.Contains(t, sql, want)
	assert.Equal(t, 1, strings.Count(sql, "DROP TABLE"))
}

// metadata_none is one set lookup per key, OR'ed and negated as a whole, and
// AND'ed after metadata_any, whatever its size.
func TestApplyMetadataTerms_NoneIsANegatedORGroup(t *testing.T) {
	sql := renderMetadataTerms(t, domain.MetadataTermFilter{
		Any:  []domain.MetadataMatch{{Key: "idp_group_ids", Value: "g1"}},
		None: []domain.MetadataMatch{{Key: "idp_group_ids", Value: "g2"}, {Key: "idp_group_names", Value: "ops"}},
	})
	want := `WHERE (account_id = 'acct') AND (project_id = 'proj') AND (` +
		contains(`{"idp_group_ids":"g1"}`, `{"idp_group_ids":["g1"]}`) +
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
