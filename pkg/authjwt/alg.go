package authjwt

import (
	"encoding/base64"
	"encoding/json/v2"
	"fmt"
	"strings"
)

// allowedAlgs is the JWT-SVID §3 allow-list and ML-DSA (RFC 9964). "none"
// and HMAC variants are deliberately absent — presenting either MUST be rejected.
var allowedAlgs = map[string]struct{}{
	"ES256": {}, "ES384": {}, "ES512": {},
	"RS256": {}, "RS384": {}, "RS512": {},
	"PS256": {}, "PS384": {}, "PS512": {},
	"ML-DSA-44": {}, "ML-DSA-65": {}, "ML-DSA-87": {},
}

// validateAlg gates incoming tokens to allowedAlgs before any
// signature work runs. Defense-in-depth — a bundle published without per-key
// alg shouldn't widen what the verifier will accept.
func validateAlg(tokenStr string) error {
	header, _, found := strings.Cut(tokenStr, ".")
	if !found || header == "" {
		return fmt.Errorf("%w: token is not a compact JWS", ErrInvalidToken)
	}
	raw, err := base64.RawURLEncoding.DecodeString(header)
	if err != nil {
		return fmt.Errorf("%w: header is not valid base64url: %v", ErrInvalidToken, err)
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	if err := json.Unmarshal(raw, &hdr); err != nil {
		return fmt.Errorf("%w: header is not valid JSON: %v", ErrInvalidToken, err)
	}
	if hdr.Alg == "" {
		return fmt.Errorf("%w: alg header is missing", ErrInvalidToken)
	}
	if _, ok := allowedAlgs[hdr.Alg]; !ok {
		return fmt.Errorf("%w: %q is not an accepted algorithm", ErrInvalidToken, hdr.Alg)
	}
	return nil
}
