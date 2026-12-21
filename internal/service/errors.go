package service

import (
	"errors"
	"fmt"

	"github.com/uptrace/bun/driver/pgdriver"
)

// isDuplicateKeyError returns true if err is a PostgreSQL unique constraint violation (SQLSTATE 23505).
// Uses errors.As to handle wrapped errors from bun/pgdriver.
func isDuplicateKeyError(err error) bool {
	var pgErr pgdriver.Error
	return errors.As(err, &pgErr) && pgErr.Field('C') == "23505"
}

// isCredentialPolicyGoneError reports whether err is the foreign key
// violation (SQLSTATE 23503) of an identity write naming a credential policy
// that was deleted after it was checked.
func isCredentialPolicyGoneError(err error) bool {
	var pgErr pgdriver.Error
	return errors.As(err, &pgErr) && pgErr.Field('C') == "23503" &&
		pgErr.Field('n') == "identities_credential_policy_id_fkey"
}

// ErrInvalidOwnerArgument marks a caller-fixable owner/account argument on the
// owner-scoped destructive paths (OffboardOwner, RevokeAllActiveForOwner): an
// empty, whitespace-only, or unpadded-vs-stored owner is a malformed request —
// typically a broken SCIM event — not a transient fault. Handlers map it to
// 400 so a retry-driven worker surfaces the event as a data bug instead of
// retrying a "500" forever.
var ErrInvalidOwnerArgument = errors.New("invalid owner-scoped revocation argument")

// IdentityDeactivatedConflictError is returned by RegisterIdentity when the
// external_id collides with an existing identity that is DEACTIVATED (soft
// deleted). Because deletes are soft, the deactivated row keeps the
// UNIQUE(account_id, project_id, external_id) slot, so registration can't reuse
// the external_id. Rather than an opaque "already exists" 409 — confusing
// because the conflicting identity is hidden from the default (active-only)
// registry view — this carries the existing identity's id so the caller can
// reactivate it (or knowingly choose a different external_id).
type IdentityDeactivatedConflictError struct {
	ExternalID string
	ExistingID string
}

func (e *IdentityDeactivatedConflictError) Error() string {
	return fmt.Sprintf(
		"an identity with external_id %q already exists but is deactivated (id: %s); reactivate it or register with a different external_id",
		e.ExternalID, e.ExistingID,
	)
}
