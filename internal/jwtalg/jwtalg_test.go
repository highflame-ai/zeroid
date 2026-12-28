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
		"ML-DSA-44": {false, true},
		"none":      {false, false},
		"HS256":     {false, false},
		"":          {false, false},
	} {
		tok := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"`+alg+`"}`)) + ".e30."
		for name, got := range map[string]struct {
			err error
			ok  bool
		}{"Validate": {Validate(tok), want.validate}, "ValidateWithMLDSA": {ValidateWithMLDSA(tok), want.assertion},
			"any assertion":     {ValidateAssertion(tok, Classical), want.assertion},
			"ML-DSA assertion":  {ValidateAssertion(tok, PostQuantum), alg == "ML-DSA-65" || alg == "ML-DSA-87"},
			"compact assertion": {ValidateAssertion(tok, PostQuantumCompact), want.assertion && !want.validate},
			"CNSA assertion":    {ValidateAssertion(tok, CNSA2), alg == "ML-DSA-87"},
			"no profile set":    {ValidateAssertion(tok, ""), want.assertion}} {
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
		require.ErrorIs(t, ValidateAssertion(token(header), PostQuantum), ErrUnsupportedAlg, header)
	}
	require.ErrorIs(t, Validate(token(`{"alg":"none","ALG":"ES256"}`)), ErrUnsupportedAlg)
}

func TestParseProfile(t *testing.T) {
	for name, want := range map[string]Profile{"": Classical, "classical": Classical, "post-quantum": PostQuantum, "post-quantum-compact": PostQuantumCompact, "cnsa-2.0": CNSA2} {
		got, err := ParseProfile(name)
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	for _, name := range []string{"cnsa", "CNSA-2.0", "pq", " classical"} {
		_, err := ParseProfile(name)
		require.Error(t, err, name)
	}
}
