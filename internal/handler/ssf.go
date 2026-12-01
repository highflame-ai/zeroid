package handler

import (
	"context"
	"errors"
	"net/http"

	"github.com/danielgtaylor/huma/v2"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/service"
)

// SSFPushInput is an RFC 8935 push delivery: the body is a compact-serialized
// Security Event Token, not JSON. RawBody takes it verbatim.
type SSFPushInput struct {
	RawBody []byte
}

// SSFPushOutput is empty by design. RFC 8935 §2.3 says a successful delivery
// answers 202 with no body, so there is nothing for a transmitter to parse.
type SSFPushOutput struct {
	Status int
}

// ssfPushOp receives a Security Event Token and applies it.
//
// AUTHENTICATION IS THE SET'S SIGNATURE, which is why this sits on the public
// router with no secret. The transmitter is an IdP we do not share a secret
// with; what makes the event trustworthy is that it is signed by a key in the
// JWKS of an issuer row this deployment already trusts for people. A bearer
// token in front of this would add nothing the signature does not already
// give, and would mean provisioning one per IdP.
//
// Status codes follow RFC 8935 §2.3 and §2.4:
//
//   - 202 the SET was accepted. Also returned for a verified SET carrying no
//     event we act on: it was a valid delivery, there was simply nothing to do,
//     and answering an error would make a transmitter retry forever.
//   - 400 the SET is malformed.
//   - 401 no trusted issuer row verified it.
//   - 500 the SET was good but the revocation failed. The transmitter must
//     retry, and the whole operation is idempotent.
//
// Known deviation: the error body is huma's standard problem shape rather than
// the `err` / `description` object RFC 8935 §2.4 defines. Transmitters key on
// the status code, and a custom body shape is not worth a bespoke response
// type here. Recorded in tests/integration/COMPLIANCE.md.
func (a *API) ssfPushOp(ctx context.Context, input *SSFPushInput) (*SSFPushOutput, error) {
	if a.ssfReceiver == nil {
		return nil, huma.Error501NotImplemented("no SSF receiver is configured on this deployment")
	}

	result, err := a.ssfReceiver.Receive(ctx, string(input.RawBody))
	if err != nil {
		switch {
		case errors.Is(err, service.ErrSSFNoSupportedEvent):
			// Valid delivery, nothing to act on. Accept it.
			log.Debug().Err(err).Msg("SSF: accepted a SET with no actionable event")

			return &SSFPushOutput{Status: http.StatusAccepted}, nil

		case errors.Is(err, service.ErrSSFMalformed):
			log.Warn().Err(err).Msg("SSF: malformed SET")

			return nil, huma.Error400BadRequest("the Security Event Token is malformed")

		case errors.Is(err, service.ErrSSFUntrustedIssuer), errors.Is(err, service.ErrSSFVerificationFailed):
			log.Warn().Err(err).Msg("SSF: SET did not verify against any trusted issuer row")

			return nil, huma.Error401Unauthorized("the Security Event Token did not verify against a trusted issuer")

		default:
			// Verified but not fully applied. 500 so the transmitter retries;
			// the operation is idempotent, so a retry costs nothing and
			// completes the accounts this pass missed.
			log.Error().Err(err).Msg("SSF: verified SET but revocation failed or partially applied")

			return nil, huma.Error500InternalServerError("the signal was accepted but could not be fully applied; retry")
		}
	}

	log.Info().
		Str("event_type", result.EventType).
		Int("accounts", len(result.Accounts)).
		Int64("credentials_revoked", result.CredentialsRevoked).
		Msg("SSF: applied a signal")

	return &SSFPushOutput{Status: http.StatusAccepted}, nil
}
