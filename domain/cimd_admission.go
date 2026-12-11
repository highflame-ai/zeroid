package domain

import (
	"time"

	"github.com/uptrace/bun"
)

// CIMDAdmissionMode says which Client ID Metadata Document clients an account
// admits.
type CIMDAdmissionMode string

const (
	// CIMDAdmissionAny admits a client from any domain. It is the mode of an
	// account with no stored policy.
	CIMDAdmissionAny CIMDAdmissionMode = "any"
	// CIMDAdmissionListed admits only clients whose client_id host matches an
	// entry. With no entries it admits no client.
	CIMDAdmissionListed CIMDAdmissionMode = "listed"
)

// IsValid reports whether m is a known mode.
func (m CIMDAdmissionMode) IsValid() bool {
	return m == CIMDAdmissionAny || m == CIMDAdmissionListed
}

// CIMDAdmissionPolicy is one account's rule for which Client ID Metadata
// Document clients its people may authorize. It is checked after the person
// signs in, because a CIMD client carries no tenant and the account is known
// only from the resolved principal. The deployment-wide cimd.allowed_domains
// list still applies first, before the document is fetched.
//
// An account with no row behaves as CIMDAdmissionAny.
type CIMDAdmissionPolicy struct {
	bun.BaseModel `bun:"table:cimd_admission_policies,alias:cimdap"`

	AccountID string            `bun:"account_id,pk,type:varchar(255)"                        json:"account_id"`
	Mode      CIMDAdmissionMode `bun:"mode,type:varchar(16),notnull"                          json:"mode"`
	// Domains are normalized entries: a lower-case host ("app.example.com")
	// or a wildcard ("*.example.com", every host below example.com but not
	// example.com itself). Kept when the mode is any, so switching back to
	// listed restores them.
	Domains   []string  `bun:"domains,array"                                          json:"domains"`
	UpdatedBy string    `bun:"updated_by,type:varchar(255),notnull"                   json:"updated_by"`
	CreatedAt time.Time `bun:"created_at,nullzero,notnull,default:current_timestamp"  json:"created_at"`
	UpdatedAt time.Time `bun:"updated_at,nullzero,notnull,default:current_timestamp"  json:"updated_at"`
}
