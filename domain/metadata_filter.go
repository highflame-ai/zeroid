package domain

import (
	"errors"
	"fmt"
	"strings"
)

// MaxMetadataTermValues caps how many terms one list request may carry in
// EACH of metadata_any and metadata_none (the same cap as the locate route's
// id lists). Each term becomes two jsonb containment checks.
const MaxMetadataTermValues = 1000

// ErrTooManyMetadataTerms is returned when a metadata_any or metadata_none
// parameter carries more than MaxMetadataTermValues terms.
var ErrTooManyMetadataTerms = errors.New("too many metadata filter values")

// MetadataMatch is one key:value term of the any-of / none-of metadata
// filters: it matches an identity whose metadata[Key] is the string Value, or
// an array that contains the string Value.
type MetadataMatch struct {
	Key   string
	Value string
}

// MetadataTermFilter is the pair of set filters a list applies to metadata.
// An identity is kept when it matches at least one Any term (or Any is empty)
// and matches no None term. Both are AND'ed with every other list filter.
type MetadataTermFilter struct {
	Any  []MetadataMatch
	None []MetadataMatch
}

// ParseMetadataTerms parses the repeated key:value terms of one parameter
// (param names it in errors). The key is everything before the first ':' and
// the value everything after it, so a value may itself contain ':' or ','.
// Values are matched exactly: no trimming and no case folding. Duplicate
// terms are dropped; the cap counts the terms as sent.
func ParseMetadataTerms(param string, raw []string) ([]MetadataMatch, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	if len(raw) > MaxMetadataTermValues {
		return nil, fmt.Errorf("%w: %s accepts at most %d values, got %d", ErrTooManyMetadataTerms, param, MaxMetadataTermValues, len(raw))
	}
	out := make([]MetadataMatch, 0, len(raw))
	seen := make(map[MetadataMatch]struct{}, len(raw))
	for _, term := range raw {
		key, value, ok := strings.Cut(term, ":")
		if !ok || key == "" || value == "" {
			return nil, fmt.Errorf("invalid %s filter: expected non-empty key:value, got %q", param, term)
		}
		m := MetadataMatch{Key: key, Value: value}
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out, nil
}
