// Package jwtalg rejects JWTs whose alg isn't in the JWT-SVID §3 allow-list.
// Run Validate before jwx parses anything so alg=none / HS* dies up-front
// rather than depending on the verifier's defaults.
package jwtalg

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/lestrrat-go/jwx/v4/jwa"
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

// MLDSA maps each ML-DSA parameter set to its JWS algorithm.
var MLDSA = map[mldsa.Parameters]jwa.SignatureAlgorithm{
	mldsa.MLDSA44(): jwa.MLDSA44(),
	mldsa.MLDSA65(): jwa.MLDSA65(),
	mldsa.MLDSA87(): jwa.MLDSA87(),
}

// Profile names the signature algorithms the server uses with the parties that
// register a key with it, and signs its own tokens with (keys.crypto_profile).
type Profile string

const (
	// Classical accepts every supported algorithm, ML-DSA included. The zero
	// value means the same.
	Classical Profile = "classical"
	// PostQuantum is ML-DSA (FIPS 204, RFC 9964) of NIST category 3 or higher.
	PostQuantum Profile = "post-quantum"
	// PostQuantumCompact adds ML-DSA-44 (category 2), for deployments whose
	// proxies cannot carry the larger signatures.
	PostQuantumCompact Profile = "post-quantum-compact"
	// CNSA2 is ML-DSA-87, the only parameter set CNSA 2.0 allows.
	CNSA2 Profile = "cnsa-2.0"
)

// ParseProfile reads a configured profile name. Empty is Classical.
func ParseProfile(name string) (Profile, error) {
	switch p := Profile(name); p {
	case "":
		return Classical, nil
	case Classical, PostQuantum, PostQuantumCompact, CNSA2:
		return p, nil
	}
	return "", fmt.Errorf("crypto profile %q is not one of %q, %q, %q, %q", name, Classical, PostQuantum, PostQuantumCompact, CNSA2)
}

// Algs lists what an agent or an OAuth client may sign with the key it
// registered here. Discovery publishes the same list.
func (p Profile) Algs() []string {
	switch p {
	case PostQuantum:
		return []string{"ML-DSA-65", "ML-DSA-87"}
	case PostQuantumCompact:
		return []string{"ML-DSA-44", "ML-DSA-65", "ML-DSA-87"}
	case CNSA2:
		return []string{"ML-DSA-87"}
	}
	return slices.Concat(classical, PostQuantumCompact.Algs())
}

// Accepts reports whether alg is one of Algs.
func (p Profile) Accepts(alg string) bool { return slices.Contains(p.Algs(), alg) }

// PostQuantumOnly reports whether the profile refuses classical signatures.
func (p Profile) PostQuantumOnly() bool {
	return p == PostQuantum || p == PostQuantumCompact || p == CNSA2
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
	return check(tokenStr, Classical.Algs())
}

// ValidateAssertion is Validate for a JWT that an agent or an OAuth client
// signed with its registered key: an assertion, an actor token or a key proof.
func ValidateAssertion(tokenStr string, p Profile) error {
	return check(tokenStr, p.Algs())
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
