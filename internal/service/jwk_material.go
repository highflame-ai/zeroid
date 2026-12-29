package service

import (
	"crypto/mldsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"slices"
	"strings"

	"github.com/highflame-ai/zeroid/internal/jwtalg"
)

// privateJWKMembers are the JWK members that carry private or symmetric key
// material (RFC 7518 §6.2.2, §6.3.2, §6.4.1; "priv" is the private key of an
// AKP key, which ML-DSA uses). A client key set exists to let
// this server VERIFY the client's signatures; none of these belong in it.
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k", "priv"}

// minClientRSAModulusBits is the smallest RSA modulus accepted in a client key
// set (NIST SP 800-131A; RFC 7518 §3.3 requires at least 2048 for RS*/PS*).
const minClientRSAModulusBits = 2048

// clientECCurveAlg maps each accepted EC curve to the one JWS algorithm a key
// on it can produce. The set matches what the client-assertion verifier
// accepts (internal/jwtalg: ES256, ES384, ES512).
var clientECCurveAlg = map[string]string{
	"P-256": "ES256",
	"P-384": "ES384",
	"P-521": "ES512",
}

// clientRSAAlgs are the RSA JWS algorithms the client-assertion verifier
// accepts (internal/jwtalg).
var clientRSAAlgs = map[string]bool{
	"RS256": true, "RS384": true, "RS512": true,
	"PS256": true, "PS384": true, "PS512": true,
}

// errNotJWKSet: the document does not decode as a JWK Set (or a bare JWK) at
// all, so there are no key members to judge.
var errNotJWKSet = errors.New("jwks is not a JWK Set")

// rawJWKSKeys decodes raw as a JWK Set and returns each key's members still as
// raw JSON. Reading the members ourselves, rather than through jwk.Parse, is
// the point: a parser may keep a private member on a key that is supposed to be
// public, or drop a member the caller never sees, and either way the decision
// must be made on what the publisher actually sent.
//
// A document with no `keys` member is read as a single bare JWK, because that
// is how jwk.Parse reads it too. Returning "no keys" for it instead would let a
// lone private key pass every check here and then be accepted by the parser as
// a set of one.
func rawJWKSKeys(raw []byte) ([]map[string]json.RawMessage, error) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, errNotJWKSet
	}

	keysRaw, ok := doc["keys"]
	if !ok {
		return []map[string]json.RawMessage{doc}, nil
	}

	var keys []map[string]json.RawMessage
	if err := json.Unmarshal(keysRaw, &keys); err != nil {
		return nil, fmt.Errorf("%w: keys must be an array of JWK objects", errNotJWKSet)
	}

	return keys, nil
}

// rawJWKString reads a string member. A member that is present but not a JSON
// string is an error, so a type-confused value cannot slip past a check that
// only looks at strings.
func rawJWKString(key map[string]json.RawMessage, name string) (string, bool, error) {
	v, ok := key[name]
	if !ok {
		return "", false, nil
	}
	var s string
	if err := json.Unmarshal(v, &s); err != nil {
		return "", true, fmt.Errorf("jwks key member %q must be a string", name)
	}

	return s, true, nil
}

// refusePrivateJWK refuses a key that carries private or symmetric key
// material, and returns the key's type, which may be one this server does not
// know.
//
// Errors name the offending member or type, never a value from the key.
func refusePrivateJWK(key map[string]json.RawMessage) (string, error) {
	// Compared case-insensitively: a member spelled "D" is not the RFC's
	// private exponent, but it would be stored verbatim all the same, and
	// whatever it carries has no business in a public key set.
	for name := range key {
		lower := strings.ToLower(name)
		if slices.Contains(privateJWKMembers, lower) {
			return "", fmt.Errorf("jwks key carries private or symmetric key material (%q); publish only public keys", lower)
		}
	}

	kty, ok, err := rawJWKString(key, "kty")
	if err != nil {
		return "", err
	}
	if !ok {
		return "", errors.New("jwks key has no kty")
	}
	if kty == "oct" {
		return "", errors.New("jwks key is a symmetric key (kty \"oct\"); publish only public keys")
	}

	return kty, nil
}

// refusePrivateJWKSMaterial checks every key of a raw JWK Set with
// refusePrivateJWK. It is the check for sets this server did not vet at
// registration (a fetched jwks_uri, a stored row that predates the check), and
// deliberately narrower than validatePublicSigningJWKS: it refuses what is
// unsafe to hold rather than everything that is unusual. So a client may publish
// a key this server does not verify with, such as an Ed25519 one, beside the key
// it signs with (RFC 7517 §5). Such a key verifies nothing: the algorithm is
// checked on its own.
func refusePrivateJWKSMaterial(raw []byte) error {
	keys, err := rawJWKSKeys(raw)
	if err != nil {
		return err
	}
	for _, k := range keys {
		if _, err := refusePrivateJWK(k); err != nil {
			return err
		}
	}

	return nil
}

// validatePublicSigningJWKS is the registration-time check for an inline
// client JWK Set. Beyond refusing private, symmetric and other kinds of key, each
// key must be usable by the client-assertion verifier: EC on P-256, P-384 or
// P-521; RSA with a modulus of at least 2048 bits; ML-DSA, which
// must declare its `alg` (RFC 9964); an `alg`, when present, that
// the key can produce and the verifier accepts; and a `use`, when present, of
// "sig".
//
// It runs on the raw members, before jwk.Parse; the caller still parses the set
// afterwards to catch anything structurally malformed.
func validatePublicSigningJWKS(raw []byte) error {
	keys, err := rawJWKSKeys(raw)
	if err != nil {
		return err
	}

	for _, k := range keys {
		kty, err := refusePrivateJWK(k)
		if err != nil {
			return err
		}

		alg, hasAlg, err := rawJWKString(k, "alg")
		if err != nil {
			return err
		}

		switch kty {
		case "EC":
			crv, _, err := rawJWKString(k, "crv")
			if err != nil {
				return err
			}
			want, ok := clientECCurveAlg[crv]
			if !ok {
				return fmt.Errorf("jwks EC key curve %.16q is not accepted; use P-256, P-384 or P-521", crv)
			}
			if hasAlg && alg != want {
				return fmt.Errorf("jwks EC key on %s must declare alg %s (got %.16q)", crv, want, alg)
			}

		case "RSA":
			n, _, err := rawJWKString(k, "n")
			if err != nil {
				return err
			}
			modulus, err := base64.RawURLEncoding.DecodeString(n)
			if err != nil || len(modulus) == 0 {
				return errors.New("jwks RSA key has no valid modulus")
			}
			if bits := new(big.Int).SetBytes(modulus).BitLen(); bits < minClientRSAModulusBits {
				return fmt.Errorf("jwks RSA key modulus is %d bits; at least %d are required", bits, minClientRSAModulusBits)
			}
			if hasAlg && !clientRSAAlgs[alg] {
				return fmt.Errorf("jwks RSA key alg %.16q is not accepted; use RS256/384/512 or PS256/384/512", alg)
			}

		case "AKP":
			if err := validateMLDSAJWK(k, alg); err != nil {
				return err
			}

		default:
			return fmt.Errorf("jwks key type %.16q is not accepted; only EC, RSA and ML-DSA (AKP) signing keys are", kty)
		}

		use, hasUse, err := rawJWKString(k, "use")
		if err != nil {
			return err
		}
		if hasUse && use != "sig" {
			return fmt.Errorf("jwks key use must be \"sig\" (got %.16q)", use)
		}
	}

	return nil
}

// validateMLDSAJWK checks a public AKP key: alg names its parameter set and is
// required (RFC 9964), and pub must be a key of that set.
func validateMLDSAJWK(key map[string]json.RawMessage, alg string) error {
	for params, want := range jwtalg.MLDSA {
		if alg != want.String() {
			continue
		}
		pub, _, err := rawJWKString(key, "pub")
		if err != nil {
			return err
		}
		raw, err := base64.RawURLEncoding.DecodeString(pub)
		if err != nil {
			return fmt.Errorf("jwks %s key has no valid pub", alg)
		}
		if _, err := mldsa.NewPublicKey(params, raw); err != nil {
			return fmt.Errorf("jwks %s key has no valid pub", alg)
		}
		return nil
	}
	return fmt.Errorf("jwks AKP key alg %.16q is not accepted; use ML-DSA-44, ML-DSA-65 or ML-DSA-87", alg)
}
