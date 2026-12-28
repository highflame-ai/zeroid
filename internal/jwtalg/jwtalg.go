// Package jwtalg rejects JWTs whose alg isn't in the JWT-SVID §3 allow-list.
// Run Validate before jwx parses anything so alg=none / HS* dies up-front
// rather than depending on the verifier's defaults.
package jwtalg

import (
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"
)

// ErrUnsupportedAlg covers both "alg outside the allow-list" and a malformed
// header. Maps to 400/401 — caller-fixable, not a server fault.
var ErrUnsupportedAlg = errors.New("unsupported JWT algorithm")

// classical is the literal set from JWT-SVID §3. Note the absence of "none"
// and HS* — those are the things this whole file exists to reject.
var classical = []string{
	"ES256", "ES384", "ES512",
	"RS256", "RS384", "RS512",
	"PS256", "PS384", "PS512",
}

// postQuantum is ML-DSA (FIPS 204, RFC 9964).
var postQuantum = []string{"ML-DSA-65", "ML-DSA-87"}

// AssertionAlgs lists what an agent or an OAuth client may sign with the key it
// registered here: every accepted algorithm, or ML-DSA alone. Discovery
// publishes the same list.
func AssertionAlgs(postQuantumOnly bool) []string {
	if postQuantumOnly {
		return postQuantum
	}
	return slices.Concat(classical, postQuantum)
}

// Validate decodes only the protected header (everything before the first
// ".") and checks alg against the JWT-SVID allow-list. No signature work runs.
func Validate(tokenStr string) error {
	return check(tokenStr, classical)
}

// ValidateWithMLDSA is Validate for a JWT whose key may also be ML-DSA, such as
// an access token this server signed. Tokens of external issuers go through
// Validate.
func ValidateWithMLDSA(tokenStr string) error {
	return check(tokenStr, AssertionAlgs(false))
}

// ValidateAssertion is Validate for a JWT that an agent or an OAuth client
// signed with its registered key: an assertion, an actor token or a key proof.
func ValidateAssertion(tokenStr string, postQuantumOnly bool) error {
	return check(tokenStr, AssertionAlgs(postQuantumOnly))
}

func check(tokenStr string, algs []string) error {
	alg, err := headerAlg(tokenStr)
	if err != nil {
		return err
	}
	if !slices.Contains(algs, alg) {
		return fmt.Errorf("%w: %q is not accepted here", ErrUnsupportedAlg, alg)
	}
	return nil
}

// headerAlg reads the alg member of a compact JWS's protected header. It must
// read the member jwx verifies with, so it uses encoding/json/v2: v1 also takes
// "ALG" for "alg", and the last of two. v2 matches names exactly and refuses a
// repeated one.
func headerAlg(tokenStr string) (string, error) {
	header, _, found := strings.Cut(tokenStr, ".")
	if !found || header == "" {
		return "", fmt.Errorf("%w: token is not a compact JWS", ErrUnsupportedAlg)
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return "", fmt.Errorf("%w: header is not valid base64url: %v", ErrUnsupportedAlg, err)
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return "", fmt.Errorf("%w: header is not valid JSON: %v", ErrUnsupportedAlg, err)
	}
	if hdr.Alg == "" {
		return "", fmt.Errorf("%w: alg header is missing", ErrUnsupportedAlg)
	}
	return hdr.Alg, nil
}
