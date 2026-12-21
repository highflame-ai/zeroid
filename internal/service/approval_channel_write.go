package service

import (
	"context"
	"errors"

	"github.com/highflame-ai/zeroid/domain"
)

// ErrApprovalChannelWriteNotTrusted is returned when a write would set the
// approval_channel sub-type on an identity or change it on an approval
// channel, would issue a credential (API key, public key, OAuth client or
// client secret) for an approval channel, or would change or delete a
// credential policy that a live approval channel depends on, and the request
// was not marked with WithTrustedApprovalChannelWrite. Handlers map it to 403.
// The message ends with the same words in every case; embedders match on them.
var ErrApprovalChannelWriteNotTrusted = errors.New(
	"setting or changing sub_type approval_channel, issuing a credential for an approval channel, " +
		"or changing a credential policy an approval channel depends on, requires a trusted approval-channel write")

type trustedApprovalChannelWriteKey struct{}

// WithTrustedApprovalChannelWrite marks ctx as coming from a caller the
// deployer trusts to create and manage approval channels.
func WithTrustedApprovalChannelWrite(ctx context.Context) context.Context {
	return context.WithValue(ctx, trustedApprovalChannelWriteKey{}, true)
}

// TrustedApprovalChannelWrite reports whether ctx carries the mark set by
// WithTrustedApprovalChannelWrite.
func TrustedApprovalChannelWrite(ctx context.Context) bool {
	v, _ := ctx.Value(trustedApprovalChannelWriteKey{}).(bool)
	return v
}

// requireTrustedApprovalChannelWrite refuses a write that sets the
// approval_channel sub-type unless ctx is trusted.
func requireTrustedApprovalChannelWrite(ctx context.Context, subType domain.SubType) error {
	if subType == domain.SubTypeApprovalChannel && !TrustedApprovalChannelWrite(ctx) {
		return ErrApprovalChannelWriteNotTrusted
	}
	return nil
}

// IsApprovalChannel reports whether identity is an approval channel: its
// sub_type is approval_channel. No scope makes an identity one.
func IsApprovalChannel(identity *domain.Identity) bool {
	return identity != nil && identity.SubType == domain.SubTypeApprovalChannel
}

// RequireTrustedCredentialWrite refuses issuing a credential for identity
// (an API key, a public key, an OAuth client bound to it) when identity is an
// approval channel and ctx is not marked with WithTrustedApprovalChannelWrite.
func (s *IdentityService) RequireTrustedCredentialWrite(ctx context.Context, identity *domain.Identity) error {
	if IsApprovalChannel(identity) && !TrustedApprovalChannelWrite(ctx) {
		return ErrApprovalChannelWriteNotTrusted
	}
	return nil
}
