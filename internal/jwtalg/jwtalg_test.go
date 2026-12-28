package jwtalg

import (
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

// ML-DSA passes only for what an agent or client signs; none and HS* never do.
func TestMLDSAOnlyInAssertions(t *testing.T) {
	for alg, want := range map[string]struct{ validate, assertion bool }{
		"ES256":     {true, true},
		"RS256":     {true, true},
		"ML-DSA-65": {false, true},
		"ML-DSA-87": {false, true},
		"ML-DSA-44": {false, false},
		"none":      {false, false},
		"HS256":     {false, false},
		"":          {false, false},
	} {
		tok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"`+alg+`"}`)) + ".e30."
		for name, got := range map[string]struct {
			err error
			ok  bool
		}{"Validate": {Validate(tok), want.validate}, "ValidateWithMLDSA": {ValidateWithMLDSA(tok), want.assertion},
			"any assertion":    {ValidateAssertion(tok, false), want.assertion},
			"ML-DSA assertion": {ValidateAssertion(tok, true), want.assertion && !want.validate}} {
			if got.ok {
				require.NoError(t, got.err, "%s %q", name, alg)
			} else {
				require.ErrorIs(t, got.err, ErrUnsupportedAlg, "%s %q", name, alg)
			}
		}
	}
}

// jwx verifies with the member spelled exactly "alg". A header that spells
// another one like it must not be judged by that one.
func TestHeaderAlgIsTheOneVerified(t *testing.T) {
	token := func(header string) string { return base64.RawURLEncoding.EncodeToString([]byte(header)) + ".e30." }
	for _, header := range []string{
		`{"alg":"ES256","ALG":"ML-DSA-65"}`,
		`{"ALG":"ML-DSA-65","alg":"ES256"}`,
		`{"Alg":"ML-DSA-65"}`,
		`{"alg":"ES256","alg":"ML-DSA-65"}`,
		`{"alg":"ML-DSA-65","alg":"ES256"}`,
	} {
		require.ErrorIs(t, ValidateAssertion(token(header), true), ErrUnsupportedAlg, header)
	}
	require.ErrorIs(t, Validate(token(`{"alg":"none","ALG":"ES256"}`)), ErrUnsupportedAlg)
}
