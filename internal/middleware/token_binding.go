package middleware

import (
	"context"
	"errors"
	"slices"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// OnlyForIssuer reports whether a token's audience is ZeroID alone. Any other
// audience holds the token too, and must not be able to use it here.
func OnlyForIssuer(aud []string, issuer string) bool {
	return len(aud) > 0 && !slices.ContainsFunc(aud, func(id string) bool { return id != issuer })
}

// TokenPresentation is an access token as a request presented it.
type TokenPresentation struct {
	Token  string
	Scheme string   // SchemeBearer or SchemeDPoP
	Proofs []string // the request's DPoP header values
	Method string   // the request the token authorizes
	URL    string
	Cnf    any // the verified token's cnf claim, nil when it has none
}

// BindingError is a refusal of a token that was not presented as its binding
// requires. Code is the RFC 6750 / RFC 9449 error code.
type BindingError struct{ Code, Description string }

// CheckTokenBinding holds a token to the key it is bound to (RFC 9449 §7): a
// token with a cnf claim is accepted only under the DPoP scheme with a proof,
// by the key cnf.jkt names, for this token, method and URL. A token without
// one is a Bearer token and is accepted only as that. A binding other than jkt
// is refused, because nothing here can check it.
//
// refused is set when the request is at fault. err means the proof could not
// be checked, so the token must not be accepted either.
func CheckTokenBinding(ctx context.Context, v *dpop.Verifier, p TokenPresentation) (refused *BindingError, err error) {
	if p.Cnf == nil {
		if p.Scheme == SchemeDPoP {
			return &BindingError{oautherror.InvalidToken, "the token is not DPoP-bound; present it as Bearer"}, nil
		}
		return nil, nil
	}
	if p.Scheme != SchemeDPoP {
		return &BindingError{oautherror.InvalidToken, "the token is bound to a key; present it with the DPoP scheme and a proof"}, nil
	}
	cnf, _ := p.Cnf.(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	if jkt == "" {
		return &BindingError{oautherror.InvalidToken, "the token's key binding is not supported here"}, nil
	}
	if len(p.Proofs) != 1 { // RFC 9449 §4.3: not more than one DPoP header field
		return &BindingError{oautherror.InvalidDPoPProof, "exactly one DPoP proof is required"}, nil
	}
	if v == nil {
		return nil, errors.New("no DPoP verifier configured")
	}
	_, err = v.ValidateBoundToToken(ctx, dpop.ValidateRequest{
		ProofJWT: p.Proofs[0], Method: p.Method, URL: p.URL, AccessToken: p.Token,
	}, jkt)
	if de := (*dpop.Error)(nil); errors.As(err, &de) && dpop.IsClientFault(err) {
		// The message can name the URL or key expected, so only the code goes out.
		log.Info().Err(err).Msg("DPoP proof refused")
		return &BindingError{oautherror.InvalidDPoPProof, de.Code}, nil
	}
	return nil, err
}
