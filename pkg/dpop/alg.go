package dpop

import (
	"maps"
	"slices"
)

// allowedAlgs is the DPoP signing-algorithm allow-list. Asymmetric only —
// "none" and HMAC variants are deliberately absent.
//
// Excluding HMAC variants is non-negotiable defense against algorithm-
// confusion attacks: if HS256 were allowed, an attacker could craft a proof
// signed with the public key bytes used as the HMAC secret, and the verifier
// — naively trusting the alg header — would accept it.
//
// EdDSA (Ed25519) is included as the modern best-practice signing algorithm:
// small key + signature, constant-time, no parameter-choice footguns.
var allowedAlgs = map[string]struct{}{
	"ES256": {},
	"ES384": {},
	"ES512": {},
	"EdDSA": {},
	"RS256": {},
	"RS384": {},
	"RS512": {},
	"PS256": {},
	"PS384": {},
	"PS512": {},
	// Post-quantum: FIPS 204, RFC 9964.
	"ML-DSA-44": {},
	"ML-DSA-65": {},
	"ML-DSA-87": {},
}

// AllowedAlgorithms returns a sorted copy of the alg allow-list. Useful for
// surfacing the policy in error responses / WWW-Authenticate hints.
func AllowedAlgorithms() []string {
	return slices.Sorted(maps.Keys(allowedAlgs))
}

// isAllowedAlg returns true if alg is in the allow-list.
func isAllowedAlg(alg string) bool {
	_, ok := allowedAlgs[alg]
	return ok
}
