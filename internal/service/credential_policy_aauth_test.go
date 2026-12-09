package service

import (
	"errors"
	"testing"
)

func TestValidateAAuthPreapprovedScopes(t *testing.T) {
	for _, v := range [][]string{nil, {}, {"read"}, {"files:read", "https://api.example/write"}} {
		if err := validateAAuthPreapprovedScopes(v); err != nil {
			t.Errorf("%q: %v", v, err)
		}
	}
	for _, v := range [][]string{{"read write"}, {""}, {"read", "read"}, {`a"b`}, {`a\b`}, {"lectureé"}, make([]string, 101)} {
		if err := validateAAuthPreapprovedScopes(v); !errors.Is(err, ErrInvalidPolicyField) {
			t.Errorf("%q accepted: %v", v, err)
		}
	}
}
