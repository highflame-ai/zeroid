package domain

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseMetadataTerms(t *testing.T) {
	t.Run("absent filter is nil", func(t *testing.T) {
		got, err := ParseMetadataTerms("metadata_any", nil)
		require.NoError(t, err)
		assert.Nil(t, got)
	})

	t.Run("splits on the first colon only and keeps commas", func(t *testing.T) {
		got, err := ParseMetadataTerms("metadata_any", []string{"idp_group_ids:00g1", "idp_group_names:eng:platform, infra"})
		require.NoError(t, err)
		assert.Equal(t, []MetadataMatch{
			{Key: "idp_group_ids", Value: "00g1"},
			{Key: "idp_group_names", Value: "eng:platform, infra"},
		}, got)
	})

	t.Run("values are exact: no trimming, no case folding", func(t *testing.T) {
		got, err := ParseMetadataTerms("metadata_any", []string{"k: Eng "})
		require.NoError(t, err)
		assert.Equal(t, []MetadataMatch{{Key: "k", Value: " Eng "}}, got)
	})

	t.Run("duplicates are dropped", func(t *testing.T) {
		got, err := ParseMetadataTerms("metadata_any", []string{"k:a", "k:a", "k:b"})
		require.NoError(t, err)
		assert.Equal(t, []MetadataMatch{{Key: "k", Value: "a"}, {Key: "k", Value: "b"}}, got)
	})

	for _, bad := range []string{"", "novalue", ":v", "k:", ":", "k:a\x00b", "k\x00:v", "k:\xff", "\xfe:v"} {
		t.Run(fmt.Sprintf("rejects %q", bad), func(t *testing.T) {
			_, err := ParseMetadataTerms("metadata_any", []string{"k:ok", bad})
			require.Error(t, err)
			assert.Contains(t, err.Error(), "metadata_any")
			assert.False(t, errors.Is(err, ErrTooManyMetadataTerms))
		})
	}

	t.Run("cap is inclusive", func(t *testing.T) {
		raw := make([]string, MaxMetadataTermValues)
		for i := range raw {
			raw[i] = fmt.Sprintf("k:v%d", i)
		}
		got, err := ParseMetadataTerms("metadata_any", raw)
		require.NoError(t, err)
		assert.Len(t, got, MaxMetadataTermValues)

		_, err = ParseMetadataTerms("metadata_none", append(raw, "k:one-more"))
		require.ErrorIs(t, err, ErrTooManyMetadataTerms)
		assert.Contains(t, err.Error(), "metadata_none accepts at most 1000 values, got 1001")
	})

	t.Run("cap counts terms as sent, duplicates included", func(t *testing.T) {
		raw := make([]string, MaxMetadataTermValues+1)
		for i := range raw {
			raw[i] = "k:same"
		}
		_, err := ParseMetadataTerms("metadata_any", raw)
		require.ErrorIs(t, err, ErrTooManyMetadataTerms)
	})
}
