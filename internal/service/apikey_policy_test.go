package service

import "testing"

// TestKeyOwnPolicyID pins which keys store a credential policy of their own.
// A key that would only repeat its identity's policy stores none, so it
// follows the identity when the identity moves to another policy.
func TestKeyOwnPolicyID(t *testing.T) {
	const identityPolicy = "6f1c1f0e-3b7a-4f5e-9d61-2f4b8a0c1d22"
	const otherPolicy = "0b0e7a52-8c1d-4c2e-a6f3-5d9e1b2c3a44"
	tests := []struct {
		name      string
		requested string
		want      string
	}{
		{"no policy named: the key follows its identity", "", ""},
		{"the identity's own policy named: the key follows its identity", identityPolicy, ""},
		{"the identity's policy in another spelling: the key follows its identity", "6F1C1F0E-3B7A-4F5E-9D61-2F4B8A0C1D22", ""},
		{"another policy named: the key keeps it", otherPolicy, otherPolicy},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := keyOwnPolicyID(tc.requested, identityPolicy); got != tc.want {
				t.Fatalf("keyOwnPolicyID(%q) = %q, want %q", tc.requested, got, tc.want)
			}
		})
	}
}
