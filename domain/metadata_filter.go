package domain

import (
	"errors"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MaxMetadataTermValues caps how many terms one list request may carry in
// EACH of metadata_any and metadata_none (the same cap as the locate route's
// id lists). The store groups the terms by key into one set lookup per key.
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
		if !ok {
			return nil, fmt.Errorf("invalid %s filter: expected non-empty key:value, got %q", param, term)
		}
		m := MetadataMatch{Key: key, Value: value}
		if err := ValidateMetadataMatch(m); err != nil {
			return nil, fmt.Errorf("invalid %s filter: %w, got %q", param, err, term)
		}
		if _, dup := seen[m]; dup {
			continue
		}
		seen[m] = struct{}{}
		out = append(out, m)
	}
	return out, nil
}

// ValidateMetadataMatch rejects a term the store cannot match as sent: an
// empty key or value, invalid UTF-8 (Postgres text would refuse it, and JSON
// encoding would silently replace it), or a NUL byte (Postgres text and jsonb
// cannot hold U+0000). Each would otherwise surface as a 500.
func ValidateMetadataMatch(m MetadataMatch) error {
	switch {
	case m.Key == "" || m.Value == "":
		return errors.New("expected non-empty key:value")
	case !utf8.ValidString(m.Key) || !utf8.ValidString(m.Value):
		return errors.New("key and value must be valid UTF-8")
	case strings.ContainsRune(m.Key, 0) || strings.ContainsRune(m.Value, 0):
		return errors.New("key and value must not contain a NUL byte")
	}
	return nil
}
