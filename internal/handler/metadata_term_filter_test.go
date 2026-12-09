package handler

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/danielgtaylor/huma/v2"
	"github.com/danielgtaylor/huma/v2/humatest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/domain"
)

// metadata_any and metadata_none must bind every repeated occurrence on both
// list surfaces (the `,explode` tag), and must NOT be comma-split: an IdP
// group name may contain a comma.
func TestListInputs_RepeatedMetadataTermsBindEveryValue(t *testing.T) {
	q := "metadata_any=" + url.QueryEscape("idp_group_ids:g1") +
		"&metadata_any=" + url.QueryEscape("idp_group_names:eng, infra") +
		"&metadata_none=" + url.QueryEscape("idp_group_ids:g2") +
		"&metadata_none=" + url.QueryEscape("idp_group_names:a,b")
	wantAny := []string{"idp_group_ids:g1", "idp_group_names:eng, infra"}
	wantNone := []string{"idp_group_ids:g2", "idp_group_names:a,b"}

	agents := bindListAgentsInput(t, q)
	assert.Equal(t, wantAny, agents.MetadataAny)
	assert.Equal(t, wantNone, agents.MetadataNone)
	identities := bindListIdentitiesInput(t, q)
	assert.Equal(t, wantAny, identities.MetadataAny)
	assert.Equal(t, wantNone, identities.MetadataNone)

	none := bindListAgentsInput(t, "limit=20")
	assert.Nil(t, none.MetadataAny)
	assert.Nil(t, none.MetadataNone)
	noneI := bindListIdentitiesInput(t, "limit=20")
	assert.Nil(t, noneI.MetadataAny)
	assert.Nil(t, noneI.MetadataNone)
}

// metadataTermErrorBody drives metadataTermFilter through huma so the asserted
// shape is the one a caller receives.
func metadataTermErrorBody(t *testing.T, rawQuery string) (int, map[string]any) {
	t.Helper()
	_, api := humatest.New(t)
	huma.Register(api, huma.Operation{
		OperationID: "test-metadata-any",
		Method:      http.MethodGet,
		Path:        "/identities",
	}, func(_ context.Context, in *ListIdentitiesInput) (*struct{}, error) {
		if _, err := metadataTermFilter(in.MetadataAny, in.MetadataNone); err != nil {
			return nil, err
		}
		return &struct{}{}, nil
	})
	resp := api.Get("/identities?" + rawQuery)
	var body map[string]any
	if resp.Body.Len() > 0 {
		require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &body))
	}
	return resp.Code, body
}

func TestMetadataTermFilter_Errors(t *testing.T) {
	terms := func(param string, n int) string {
		parts := make([]string, n)
		for i := range parts {
			parts[i] = fmt.Sprintf("%s=k:v%d", param, i)
		}
		return strings.Join(parts, "&")
	}
	for _, param := range []string{"metadata_any", "metadata_none"} {
		t.Run(param+" over the cap is 400 too_many_"+param+"_values", func(t *testing.T) {
			code, body := metadataTermErrorBody(t, terms(param, domain.MaxMetadataTermValues+1))
			assert.Equal(t, http.StatusBadRequest, code)
			assert.Equal(t, "too_many_"+param+"_values", body["code"])
			assert.Contains(t, body["detail"], param+" accepts at most 1000 values, got 1001")
		})

		t.Run(param+" at the cap is accepted", func(t *testing.T) {
			code, _ := metadataTermErrorBody(t, terms(param, domain.MaxMetadataTermValues))
			assert.Less(t, code, 300)
		})

		for _, bad := range []string{"novalue", ":v", "k:", "k:a\x00b", "k:\xff"} {
			t.Run(fmt.Sprintf("%s %q is 400 invalid_%s", param, bad, param), func(t *testing.T) {
				code, body := metadataTermErrorBody(t, param+"="+url.QueryEscape(bad))
				assert.Equal(t, http.StatusBadRequest, code)
				assert.Equal(t, "invalid_"+param, body["code"])
			})
		}
	}

	t.Run("the cap is per parameter", func(t *testing.T) {
		code, _ := metadataTermErrorBody(t, terms("metadata_any", domain.MaxMetadataTermValues)+"&"+terms("metadata_none", domain.MaxMetadataTermValues))
		assert.Less(t, code, 300)
	})
}
