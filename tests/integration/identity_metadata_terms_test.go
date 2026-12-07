// Any-of / none-of metadata filters (metadata_any=key:value and
// metadata_none=key:value, each repeated) on /identities and /agents/registry,
// against a real Postgres: OR within a group, AND with the other filters,
// array vs scalar values, totals, the caps, and the project pin.

package integration_test

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type metadataAnyFixture struct {
	p, q map[string]string // headers of two projects of the test account
	ext  map[string]string // fixture name → external_id
}

func ingestDiscoveredIn(t *testing.T, headers map[string]string, body map[string]any) map[string]any {
	t.Helper()
	resp := post(t, adminPath("/identities/discovered"), body, headers)
	require.Equal(t, http.StatusOK, resp.StatusCode, "ingest discovered: expected 200")
	return decode(t, resp)
}

func newMetadataAnyFixture(t *testing.T) metadataAnyFixture {
	t.Helper()
	f := metadataAnyFixture{
		p:   map[string]string{"X-Account-ID": testAccountID, "X-Project-ID": uid("mdany-p")},
		q:   map[string]string{"X-Account-ID": testAccountID, "X-Project-ID": uid("mdany-q")},
		ext: map[string]string{},
	}
	add := func(name string, headers map[string]string, origin string, metadata map[string]any) {
		f.ext[name] = uid("mdany-" + name)
		ingestDiscoveredIn(t, headers, map[string]any{
			"external_id": f.ext[name],
			"origin":      origin,
			"name":        name,
			"metadata":    metadata,
		})
	}
	add("array", f.p, "okta", map[string]any{"enabled": true, "tier": "gold", "idp_group_ids": []string{"g1", "g2"}})
	add("other-group", f.p, "okta", map[string]any{"idp_group_ids": []string{"g3"}})
	add("scalar", f.p, "okta", map[string]any{"idp_group_ids": "g1"})
	add("by-name", f.p, "okta", map[string]any{"idp_group_names": []string{"eng"}})
	add("wrong-key", f.p, "okta", map[string]any{"other": []string{"g1"}})
	add("entra", f.p, "entra", map[string]any{"idp_group_ids": []string{"g1"}})
	add("in-q", f.q, "okta", map[string]any{"idp_group_ids": []string{"g1"}})
	return f
}

func metadataTermQuery(param string, terms ...string) string {
	parts := make([]string, 0, len(terms))
	for _, term := range terms {
		parts = append(parts, param+"="+url.QueryEscape(term))
	}
	return strings.Join(parts, "&")
}

func metadataAnyQuery(terms ...string) string { return metadataTermQuery("metadata_any", terms...) }

// metadataAnyPad is metadata_any terms that match no fixture row. Appended to
// a metadata_any, they push it past the store's containment threshold (32
// terms), so the same assertions run against the set-lookup form too.
func metadataAnyPad() string {
	pad := make([]string, 40)
	for i := range pad {
		pad[i] = fmt.Sprintf("zz_pad:p%d", i)
	}
	return metadataAnyQuery(pad...)
}

// bothAnyForms runs fn once as is and once with metadataAnyPad appended to
// every list query, so a small and a large metadata_any must agree.
func bothAnyForms(t *testing.T, fn func(t *testing.T, pad string)) {
	t.Run("containment", func(t *testing.T) { fn(t, "") })
	t.Run("set lookup", func(t *testing.T) { fn(t, "&"+metadataAnyPad()) })
}

func metadataNoneQuery(terms ...string) string { return metadataTermQuery("metadata_none", terms...) }

// listedNames returns the sorted fixture names of the identities a list
// returned, read from the given body key (identities or agents).
func listedNames(t *testing.T, f metadataAnyFixture, path string, headers map[string]string, key string) []string {
	t.Helper()
	names, _ := listedNamesAndTotal(t, f, path, headers, key)
	return names
}

// listedNamesAndTotal also returns the list's total.
func listedNamesAndTotal(t *testing.T, f metadataAnyFixture, path string, headers map[string]string, key string) ([]string, int) {
	t.Helper()
	resp := get(t, adminPath(path), headers)
	require.Equal(t, http.StatusOK, resp.StatusCode, path)
	body := decode(t, resp)
	byExt := map[string]string{}
	for name, ext := range f.ext {
		byExt[ext] = name
	}
	names := []string{}
	items, _ := body[key].([]any)
	for _, it := range items {
		ext, _ := it.(map[string]any)["external_id"].(string)
		if name, ok := byExt[ext]; ok {
			names = append(names, name)
		} else {
			t.Errorf("%s returned an identity outside the fixture: %q", path, ext)
		}
	}
	sort.Strings(names)
	total, ok := body["total"].(float64)
	require.True(t, ok, "%s: total missing", path)
	return names, int(total)
}

func TestMetadataTerms_Identities(t *testing.T) {
	f := newMetadataAnyFixture(t)
	bothAnyForms(t, func(t *testing.T, pad string) { metadataTermsIdentities(t, f, pad) })
}

// metadataTermsIdentities is TestMetadataTerms_Identities for one metadata_any
// form: pad is appended to each query that carries metadata_any.
func metadataTermsIdentities(t *testing.T, f metadataAnyFixture, pad string) {
	list := func(q string) []string {
		if strings.Contains(q, "metadata_any=") {
			q += pad
		}
		return listedNames(t, f, "/identities?status=discovered&limit=100&"+q, f.p, "identities")
	}

	t.Run("matches an array element or an equal scalar", func(t *testing.T) {
		assert.Equal(t, []string{"array", "entra", "scalar"}, list(metadataAnyQuery("idp_group_ids:g1")))
	})
	t.Run("terms are OR'ed, across keys too", func(t *testing.T) {
		assert.Equal(t, []string{"by-name", "other-group"}, list(metadataAnyQuery("idp_group_ids:g3", "idp_group_names:eng")))
		assert.Equal(t, []string{"array", "by-name", "entra", "other-group", "scalar"},
			list(metadataAnyQuery("idp_group_ids:g1", "idp_group_ids:g3", "idp_group_names:eng")))
	})
	t.Run("the group is AND'ed with other filters", func(t *testing.T) {
		assert.Equal(t, []string{"array", "scalar"}, list("origin=okta&"+metadataAnyQuery("idp_group_ids:g1")))
		assert.Equal(t, []string{"array"}, list("search=array&"+metadataAnyQuery("idp_group_ids:g1", "idp_group_names:eng")))
		assert.Equal(t, []string{"array"}, list("metadata=tier:gold&"+metadataAnyQuery("idp_group_ids:g1")))
	})
	t.Run("the default status filter still applies", func(t *testing.T) {
		names := listedNames(t, f, "/identities?limit=100&"+metadataAnyQuery("idp_group_ids:g1")+pad, f.p, "identities")
		assert.Empty(t, names, "without status=discovered the list excludes discovered rows")
	})
	t.Run("no match is an empty list", func(t *testing.T) {
		assert.Empty(t, list(metadataAnyQuery("idp_group_ids:nope", "idp_group_names:G1")))
	})
	t.Run("pinned to the request's project", func(t *testing.T) {
		names := listedNames(t, f, "/identities?status=discovered&"+metadataAnyQuery("idp_group_ids:g1")+pad, f.q, "identities")
		assert.Equal(t, []string{"in-q"}, names)
		names = listedNames(t, f, "/identities?status=discovered&"+metadataNoneQuery("idp_group_ids:nope"), f.q, "identities")
		assert.Equal(t, []string{"in-q"}, names)
	})
	t.Run("metadata_none drops array and scalar matches", func(t *testing.T) {
		assert.Equal(t, []string{"by-name", "other-group", "wrong-key"}, list(metadataNoneQuery("idp_group_ids:g1")))
		assert.Equal(t, []string{"other-group", "wrong-key"}, list(metadataNoneQuery("idp_group_ids:g1", "idp_group_names:eng")))
		assert.Equal(t, []string{"array", "by-name", "entra", "other-group", "scalar", "wrong-key"}, list(metadataNoneQuery("idp_group_ids:nope")))
	})
	t.Run("metadata_any AND metadata_none", func(t *testing.T) {
		// Any of g1 / eng, but none that also carries g2: "array" holds g1 and g2.
		assert.Equal(t, []string{"by-name", "entra", "scalar"},
			list(metadataAnyQuery("idp_group_ids:g1", "idp_group_names:eng")+"&"+metadataNoneQuery("idp_group_ids:g2")))
		// A term in both groups excludes: none wins.
		assert.Empty(t, list(metadataAnyQuery("idp_group_ids:g3")+"&"+metadataNoneQuery("idp_group_ids:g3")))
		// And AND'ed with origin.
		assert.Equal(t, []string{"scalar"},
			list("origin=okta&"+metadataAnyQuery("idp_group_ids:g1")+"&"+metadataNoneQuery("idp_group_ids:g2")))
	})
	t.Run("total counts the filtered set, not the page", func(t *testing.T) {
		q := metadataAnyQuery("idp_group_ids:g1", "idp_group_names:eng") + pad + "&" + metadataNoneQuery("idp_group_ids:g2")
		names, total := listedNamesAndTotal(t, f, "/identities?status=discovered&limit=1&"+q, f.p, "identities")
		assert.Len(t, names, 1)
		assert.Equal(t, 3, total)
		page2, total2 := listedNamesAndTotal(t, f, "/identities?status=discovered&limit=2&offset=2&"+q, f.p, "identities")
		assert.Len(t, page2, 1)
		assert.Equal(t, 3, total2)

		_, total = listedNamesAndTotal(t, f, "/identities?status=discovered&limit=1&"+metadataNoneQuery("idp_group_ids:g1"), f.p, "identities")
		assert.Equal(t, 3, total)
	})
}

func TestMetadataTerms_AgentsRegistry(t *testing.T) {
	f := newMetadataAnyFixture(t)
	list := func(headers map[string]string, q string) []string {
		return listedNames(t, f, "/agents/registry?status=discovered&limit=100&"+q, headers, "agents")
	}
	assert.Equal(t, []string{"array", "entra", "scalar"}, list(f.p, metadataAnyQuery("idp_group_ids:g1")))
	assert.Equal(t, []string{"by-name", "other-group"}, list(f.p, metadataAnyQuery("idp_group_ids:g3", "idp_group_names:eng")))
	assert.Equal(t, []string{"array", "scalar"}, list(f.p, "origin=okta&"+metadataAnyQuery("idp_group_ids:g1")))
	assert.Equal(t, []string{"in-q"}, list(f.q, metadataAnyQuery("idp_group_ids:g1")))
	assert.Equal(t, []string{"by-name", "other-group", "wrong-key"}, list(f.p, metadataNoneQuery("idp_group_ids:g1")))
	assert.Equal(t, []string{"by-name", "entra", "scalar"},
		list(f.p, metadataAnyQuery("idp_group_ids:g1", "idp_group_names:eng")+"&"+metadataNoneQuery("idp_group_ids:g2")))

	q := metadataAnyQuery("idp_group_ids:g1", "idp_group_names:eng") + "&" + metadataNoneQuery("idp_group_ids:g2")
	names, total := listedNamesAndTotal(t, f, "/agents/registry?status=discovered&limit=1&"+q, f.p, "agents")
	assert.Len(t, names, 1)
	assert.Equal(t, 3, total)
}

func TestMetadataTerms_Validation(t *testing.T) {
	over := make([]string, 1001)
	for i := range over {
		over[i] = fmt.Sprintf("idp_group_ids:g%d", i)
	}
	for _, path := range []string{"/identities?", "/agents/registry?"} {
		for _, param := range []string{"metadata_any", "metadata_none"} {
			resp := get(t, adminPath(path+metadataTermQuery(param, over...)), adminHeaders())
			require.Equal(t, http.StatusBadRequest, resp.StatusCode, path+param)
			assert.Equal(t, "too_many_"+param+"_values", decode(t, resp)["code"], path+param)

			for _, bad := range []string{"novalue", ":v", "k:", "k:a\x00b", "k:\xff"} {
				resp = get(t, adminPath(path+metadataTermQuery(param, bad)), adminHeaders())
				require.Equal(t, http.StatusBadRequest, resp.StatusCode, path+param+bad)
				assert.Equal(t, "invalid_"+param, decode(t, resp)["code"], path+param+bad)
			}
		}
		// The cap is per parameter: 1000 of each is accepted.
		resp := get(t, adminPath(path+metadataAnyQuery(over[:1000]...)+"&"+metadataNoneQuery(over[:1000]...)), adminHeaders())
		assert.Equal(t, http.StatusOK, resp.StatusCode, path+" at the cap")
		_ = resp.Body.Close()
	}
}

// A connector clears a metadata key (e.g. idp_group_ids when a group owner is
// removed) by re-ingesting its current metadata without it: a non-empty
// metadata on reconcile replaces the stored map wholesale, and omitting
// metadata leaves the stored one unchanged.
func TestMetadataTerms_ReconcileClearsDroppedKeys(t *testing.T) {
	headers := map[string]string{"X-Account-ID": testAccountID, "X-Project-ID": uid("mdany-rc")}
	ext := uid("mdany-rc")
	ingest := func(metadata map[string]any) map[string]any {
		body := map[string]any{"external_id": ext, "origin": "okta", "name": "rc"}
		if metadata != nil {
			body["metadata"] = metadata
		}
		return ingestDiscoveredIn(t, headers, body)["identity"].(map[string]any)
	}
	matches := func() bool {
		resp := get(t, adminPath("/identities?status=discovered&"+metadataAnyQuery("idp_group_ids:g1")), headers)
		require.Equal(t, http.StatusOK, resp.StatusCode)
		return len(decode(t, resp)["identities"].([]any)) == 1
	}

	ingest(map[string]any{"enabled": true, "idp_group_ids": []string{"g1"}})
	require.True(t, matches())

	got := ingest(nil)
	assert.Equal(t, []any{"g1"}, got["metadata"].(map[string]any)["idp_group_ids"], "omitted metadata leaves it unchanged")
	require.True(t, matches())

	got = ingest(map[string]any{"enabled": true, "idp_group_ids": []string{}})
	assert.Equal(t, []any{}, got["metadata"].(map[string]any)["idp_group_ids"], "an empty array replaces the old one")
	assert.False(t, matches())

	ingest(map[string]any{"enabled": true, "idp_group_ids": []string{"g1"}})
	require.True(t, matches())
	got = ingest(map[string]any{"enabled": true})
	_, has := got["metadata"].(map[string]any)["idp_group_ids"]
	assert.False(t, has, "a key absent from the incoming metadata is dropped")
	assert.False(t, matches())
}

// Values travel as data, not SQL: quotes, backslashes, braces, commas, '?',
// ':' and non-ASCII match exactly. Only a string, or a string element of an
// array, matches: a number, bool, object, nested array or null under the key
// never does, and metadata_none keeps every row a term does not match,
// including rows without the key.
func TestMetadataTerms_ValuesAndTypes(t *testing.T) {
	headers := map[string]string{"X-Account-ID": testAccountID, "X-Project-ID": uid("mdany-vt")}
	f := metadataAnyFixture{ext: map[string]string{}}
	tricky := `it's "eng\\ops" {a,b} ? $1 : é 😀`
	add := func(name string, metadata map[string]any) {
		f.ext[name] = uid("mdany-" + name)
		ingestDiscoveredIn(t, headers, map[string]any{"external_id": f.ext[name], "origin": "okta", "name": name, "metadata": metadata})
	}
	add("tricky-array", map[string]any{"k": []any{"x", tricky}})
	add("tricky-scalar", map[string]any{"k": tricky})
	add("tricky-key", map[string]any{`we'ird"key\\`: []any{"v"}})
	add("number", map[string]any{"k": 1})
	add("number-elem", map[string]any{"k": []any{1, true}})
	add("bool", map[string]any{"k": true})
	add("object", map[string]any{"k": map[string]any{"v": "v"}})
	add("nested", map[string]any{"k": []any{[]any{"v"}}})
	add("null", map[string]any{"k": nil})
	add("string-v", map[string]any{"k": "v", "other": 1})
	add("no-key", map[string]any{"other": "v"})

	list := func(q string) []string {
		return listedNames(t, f, "/identities?status=discovered&limit=100&"+q, headers, "identities")
	}
	assert.Equal(t, []string{"bool", "nested", "no-key", "null", "number", "number-elem", "object", "tricky-array", "tricky-key", "tricky-scalar"},
		list(metadataNoneQuery("k:v", "k:1", "k:true")))
	assert.Equal(t, []string{"bool", "nested", "no-key", "null", "number", "number-elem", "object", "string-v", "tricky-key"},
		list(metadataNoneQuery("k:"+tricky)))
	bothAnyForms(t, func(t *testing.T, pad string) {
		assert.Equal(t, []string{"tricky-array", "tricky-scalar"}, list(metadataAnyQuery("k:"+tricky)+pad))
		assert.Equal(t, []string{"tricky-key"}, list(metadataAnyQuery(`we'ird"key\\:v`)+pad))
		assert.Equal(t, []string{"string-v"}, list(metadataAnyQuery("k:v", "k:1", "k:true")+pad))
	})
	// A long value is matched exactly too.
	long := strings.Repeat("ab:c,", 2000)
	add("long", map[string]any{"k": []any{long}})
	bothAnyForms(t, func(t *testing.T, pad string) {
		assert.Equal(t, []string{"long"}, list(metadataAnyQuery("k:"+long)+pad))
	})
}

// A value cannot break out of its element of the text[] literal (the set
// lookup) or of its JSON document (the containments): each value below is
// one element, matched whole, and an element that looks like SQL NULL, an
// empty element, a separator, a brace or a quote is that literal text. A key
// with a dot is one literal top-level key, not a path.
func TestMetadataTerms_ArrayLiteralCannotBeBrokenOutOf(t *testing.T) {
	headers := map[string]string{"X-Account-ID": testAccountID, "X-Project-ID": uid("mdany-lit")}
	f := metadataAnyFixture{ext: map[string]string{}}
	add := func(name string, metadata map[string]any) {
		f.ext[name] = uid("mdany-" + name)
		ingestDiscoveredIn(t, headers, map[string]any{"external_id": f.ext[name], "origin": "okta", "name": name, "metadata": metadata})
	}
	values := map[string]string{
		"a-quote-b":  `a","b`,
		"null-text":  "NULL",
		"two-quotes": `""`,
		"open":       "{",
		"close":      "}",
		"comma":      ",",
		"quote":      `"`,
		"backslash":  `\`,
		"bs-quote":   `\"`,
		"spaced":     " v ",
		"elems":      `{"x","y"}`,
		"sql":        `'::text[]) OR true OR ARRAY['x`,
	}
	for name, v := range values {
		add(name, map[string]any{"k": []any{v}})
	}
	add("a-and-b", map[string]any{"k": []any{"a", "b"}})
	add("x-and-y", map[string]any{"k": []any{"x", "y"}})
	add("empty", map[string]any{"k": []any{""}})
	add("v", map[string]any{"k": "v"})
	add("null", map[string]any{"k": nil})
	add("dotted", map[string]any{"a.b": "v"})
	add("nested-path", map[string]any{"a": map[string]any{"b": "v"}})

	list := func(q string) []string {
		return listedNames(t, f, "/identities?status=discovered&limit=100&"+q, headers, "identities")
	}
	all := make([]string, 0, len(f.ext))
	for name := range f.ext {
		all = append(all, name)
	}
	without := func(drop ...string) []string {
		out := []string{}
		for _, n := range all {
			if !slices.Contains(drop, n) {
				out = append(out, n)
			}
		}
		sort.Strings(out)
		return out
	}

	bothAnyForms(t, func(t *testing.T, pad string) {
		for name, v := range values {
			assert.Equal(t, []string{name}, list(metadataAnyQuery("k:"+v)+pad), "metadata_any k:%s", v)
		}
		assert.Equal(t, []string{"dotted"}, list(metadataAnyQuery("a.b:v")+pad))

		// Every value in one term list: in the set-lookup form, one text[]
		// literal holding all of them.
		terms := []string{}
		names := []string{}
		for name, v := range values {
			terms = append(terms, "k:"+v)
			names = append(names, name)
		}
		sort.Strings(names)
		assert.Equal(t, names, list(metadataAnyQuery(terms...)+pad))
	})

	for name, v := range values {
		assert.Equal(t, without(name), list(metadataNoneQuery("k:"+v)), "metadata_none k:%s", v)
	}
	terms := []string{}
	names := []string{}
	for name, v := range values {
		terms = append(terms, "k:"+v)
		names = append(names, name)
	}
	assert.Equal(t, without(names...), list(metadataNoneQuery(terms...)))
	assert.Equal(t, without("dotted"), list(metadataNoneQuery("a.b:v")))

	// The longest list a request may carry, every element built to break a
	// literal, still matches only what it names.
	long := make([]string, 1000)
	for i := range long {
		long[i] = fmt.Sprintf(`k:x%d","}{\'NULL,`, i)
	}
	long[999] = "k:v"
	assert.Equal(t, []string{"v"}, list(metadataAnyQuery(long...)))
	assert.Equal(t, without("v"), list(metadataNoneQuery(long...)))
}
