package service

import (
	"net/http"

	"github.com/highflame-ai/zeroid/internal/oautherror"
)

// OAuthError is the structured error type returned by OAuthService methods.
//
// Using a concrete type (rather than fmt.Errorf("code: ...") strings) has two
// benefits:
//   - The full error chain is preserved: the cause is accessible via
//     errors.Unwrap for errors.Is / errors.As traversal.
//   - extractOAuthError in the handler uses errors.As — no brittle string parsing.
//
// The wrapped cause does NOT reach logs, and that is load-bearing rather than an
// oversight. zerolog's default ErrorMarshalFunc calls Error(), and Error() below
// deliberately excludes the cause — which is why parse failures on credential
// material (a malformed assertion, a bad client secret) cannot carry fragments
// of that material into log output. Do not "fix" logging to unwrap the chain
// without re-auditing every wrapped cause for credential content first.
type OAuthError struct {
	// Code is the RFC 6749 §5.2 error code (e.g. "invalid_grant", "invalid_client").
	Code string
	// Description is the human-readable message returned in error_description.
	Description string
	// HTTPStatus is the HTTP response status code (400, 401, 403, or 500).
	HTTPStatus int
	// err is the underlying cause; preserved for logging, not sent to clients.
	err error
}

// Error implements the error interface.
// The format is "code: description" — suitable for logging and OAuth responses.
// The underlying cause is accessible via Unwrap, not included in the string
// (to avoid leaking internal details into client-visible messages).
func (e *OAuthError) Error() string {
	if e.Description != "" {
		return e.Code + ": " + e.Description
	}
	return e.Code
}

// Unwrap returns the underlying cause, enabling errors.Is / errors.As traversal.
func (e *OAuthError) Unwrap() error {
	return e.err
}

// oauthBadRequest returns an *OAuthError with HTTP 400 and no underlying cause.
func oauthBadRequest(code, description string) *OAuthError {
	return &OAuthError{Code: code, Description: description, HTTPStatus: http.StatusBadRequest}
}

// oauthBadRequestCause returns an *OAuthError with HTTP 400 and a wrapped cause.
func oauthBadRequestCause(code, description string, cause error) *OAuthError {
	return &OAuthError{Code: code, Description: description, HTTPStatus: http.StatusBadRequest, err: cause}
}

// oauthUnauthorized returns an *OAuthError for invalid_client with HTTP 401.
func oauthUnauthorized(description string, cause error) *OAuthError {
	return &OAuthError{Code: oautherror.InvalidClient, Description: description, HTTPStatus: http.StatusUnauthorized, err: cause}
}

// oauthForbidden returns an *OAuthError with HTTP 403 and no underlying cause.
func oauthForbidden(code, description string) *OAuthError {
	return &OAuthError{Code: code, Description: description, HTTPStatus: http.StatusForbidden}
}

// oauthServerError returns an *OAuthError for server_error with HTTP 500.
func oauthServerError(description string, cause error) *OAuthError {
	return &OAuthError{Code: oautherror.ServerError, Description: description, HTTPStatus: http.StatusInternalServerError, err: cause}
}

// NewOAuthError is an OAuth error with an HTTP status, for grants registered
// from outside this package (the AAuth bridge grant in
// internal/aauth/agentprovider). The token endpoint answers it as code and
// description with status.
func NewOAuthError(code, description string, status int) *OAuthError {
	return &OAuthError{Code: code, Description: description, HTTPStatus: status}
}
