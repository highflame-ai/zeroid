// Package jwtalg rejects JWTs whose alg isn't in the JWT-SVID §3 allow-list.
// Run Validate before jwx parses anything so alg=none / HS* dies up-front
// rather than depending on the verifier's defaults.
package jwtalg

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
)

// ErrUnsupportedAlg covers both "alg outside the allow-list" and a malformed
// header. Maps to 400/401 — caller-fixable, not a server fault.
var ErrUnsupportedAlg = errors.New("unsupported JWT algorithm")

// allowed is the literal set from JWT-SVID §3. Note the absence of "none"
// and HS* — those are the things this whole file exists to reject.
var allowed = map[string]struct{}{
	"ES256": {}, "ES384": {}, "ES512": {},
	"RS256": {}, "RS384": {}, "RS512": {},
	"PS256": {}, "PS384": {}, "PS512": {},
}

// postQuantum is what ValidateWithMLDSA accepts beside allowed: ML-DSA
// (FIPS 204, RFC 9964).
var postQuantum = map[string]struct{}{
	"ML-DSA-65": {}, "ML-DSA-87": {},
}

// Validate decodes only the protected header (everything before the first
// ".") and checks alg against the allow-list. No signature work runs.
func Validate(tokenStr string) error {
	alg, err := headerAlg(tokenStr)
	if err != nil {
		return err
	}
	if _, ok := allowed[alg]; !ok {
		return fmt.Errorf("%w: %q is not in the JWT-SVID allow-list", ErrUnsupportedAlg, alg)
	}
	return nil
}

// ValidateWithMLDSA is Validate for a JWT whose key may also be ML-DSA: one an
// agent or an OAuth client signs with the key it registered here (an
// assertion, an actor token, a key proof), and an access token this server
// signed. Tokens of external issuers go through Validate.
func ValidateWithMLDSA(tokenStr string) error {
	alg, err := headerAlg(tokenStr)
	if err != nil {
		return err
	}
	if _, ok := postQuantum[alg]; ok {
		return nil
	}
	return Validate(tokenStr)
}

// ValidateMLDSAOnly accepts ML-DSA and nothing else.
func ValidateMLDSAOnly(tokenStr string) error {
	alg, err := headerAlg(tokenStr)
	if err != nil {
		return err
	}
	if _, ok := postQuantum[alg]; !ok {
		return fmt.Errorf("%w: %q is not post-quantum, which this server requires", ErrUnsupportedAlg, alg)
	}
	return nil
}

// headerAlg reads the alg member of a compact JWS's protected header.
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
