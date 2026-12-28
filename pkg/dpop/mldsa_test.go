package dpop

import (
	"encoding/base64"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

const mldsaURL = "https://as.example/oauth2/token"

func validateMLDSA(t *testing.T, proof string, opts ...Option) error {
	t.Helper()
	v, err := NewVerifier(Config{Store: NewMemoryStore()}, opts...)
	if err != nil {
		t.Fatal(err)
	}
	_, err = v.Validate(t.Context(), ValidateRequest{ProofJWT: proof, Method: "POST", URL: mldsaURL})
	return err
}

func wantCode(t *testing.T, name string, err error, code string) {
	t.Helper()
	var de *Error
	if !errors.As(err, &de) || de.Code != code {
		t.Errorf("%s: got %v, want code %s", name, err, code)
	}
}

// reheader replaces header members of a signed proof, as an attacker can.
func reheader(t *testing.T, proof string, set map[string]any) string {
	t.Helper()
	head, rest, _ := strings.Cut(proof, ".")
	raw, err := base64.RawURLEncoding.DecodeString(head)
	if err != nil {
		t.Fatal(err)
	}
	var h map[string]any
	if err := json.Unmarshal(raw, &h); err != nil {
		t.Fatal(err)
	}
	for k, v := range set {
		h[k] = v
	}
	if raw, err = json.Marshal(h); err != nil {
		t.Fatal(err)
	}
	return base64.RawURLEncoding.EncodeToString(raw) + "." + rest
}

func TestMLDSAProof(t *testing.T) {
	k65, k87 := genTestKey(t, "ML-DSA-65"), genTestKey(t, "ML-DSA-87")
	for _, k := range []testKey{genTestKey(t, "ML-DSA-44"), k65, k87} {
		if err := validateMLDSA(t, k.signProof(t, validClaims("POST", mldsaURL))); err != nil {
			t.Errorf("%s: %v", k.algStr, err)
		}
	}
	proof := k65.signProof(t, validClaims("POST", mldsaURL))

	wantCode(t, "header names a weaker parameter set", validateMLDSA(t, reheader(t, proof, map[string]any{"alg": "ML-DSA-44"})), CodeInvalidProof)
	wantCode(t, "header names another parameter set", validateMLDSA(t, reheader(t, proof, map[string]any{"alg": "ML-DSA-87"})), CodeInvalidProof)
	wantCode(t, "header names ES256", validateMLDSA(t, reheader(t, proof, map[string]any{"alg": "ES256"})), CodeInvalidProof)
	wantCode(t, "another key", validateMLDSA(t, reheader(t, proof, map[string]any{"jwk": genTestKey(t, "ML-DSA-65").public})), CodeInvalidSignature)
	wantCode(t, "private key in the header", validateMLDSA(t, k65.signProofWithPrivateJWK(t, validClaims("POST", mldsaURL))), CodeInvalidProof)
}

func TestWithAlgorithms(t *testing.T) {
	only := WithAlgorithms("ML-DSA-65", "ML-DSA-87")
	if err := validateMLDSA(t, genTestKey(t, "ML-DSA-65").signProof(t, validClaims("POST", mldsaURL)), only); err != nil {
		t.Error(err)
	}
	wantCode(t, "ML-DSA-44", validateMLDSA(t, genTestKey(t, "ML-DSA-44").signProof(t, validClaims("POST", mldsaURL)), only), CodeUnsupportedAlg)
	wantCode(t, "ES256", validateMLDSA(t, genTestKey(t, "ES256").signProof(t, validClaims("POST", mldsaURL)), only), CodeUnsupportedAlg)

	for _, algs := range [][]string{nil, {"none"}, {"HS256"}, {"ES256", "ML-DSA-45"}} {
		if _, err := NewVerifier(Config{Store: NewMemoryStore()}, WithAlgorithms(algs...)); err == nil {
			t.Errorf("WithAlgorithms(%q) must be refused", algs)
		}
	}
	algs := []string{"ML-DSA-65"}
	narrow, err := NewVerifier(Config{Store: NewMemoryStore()}, WithAlgorithms(algs...))
	if err != nil {
		t.Fatal(err)
	}
	algs[0] = "ES256"
	if got := narrow.Algorithms(); !slices.Equal(got, []string{"ML-DSA-65"}) {
		t.Errorf("the caller's slice changed the verifier: %v", got)
	}

	v, err := NewVerifier(Config{Store: NewMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(v.Algorithms(), AllowedAlgorithms()) {
		t.Errorf("default algorithms = %v", v.Algorithms())
	}
}
