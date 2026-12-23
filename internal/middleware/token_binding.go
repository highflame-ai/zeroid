package middleware

import (
	"context"
	"errors"
	"strings"

	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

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

func (e *BindingError) Error() string { return e.Code + ": " + e.Description }

// CheckTokenBinding holds a token to the key it is bound to (RFC 9449 §7): a
// token with a cnf claim is accepted only under the DPoP scheme with a proof,
// by the key cnf.jkt names, for this token, method and URL. A token without
// one is a Bearer token and is accepted only as that. A binding other than jkt
// is refused, because nothing here can check it.
//
// The error is a *BindingError when the request is at fault; any other error
// means the proof could not be checked, so the token must not be accepted
// either.
func CheckTokenBinding(ctx context.Context, v *dpop.Verifier, p TokenPresentation) error {
	if p.Cnf == nil {
		if p.Scheme == SchemeDPoP {
			return &BindingError{oautherror.InvalidToken, "the token is not DPoP-bound; present it as Bearer"}
		}
		return nil
	}
	if p.Scheme != SchemeDPoP {
		return &BindingError{oautherror.InvalidToken, "the token is bound to a key; present it with the DPoP scheme and a proof"}
	}
	cnf, _ := p.Cnf.(map[string]any)
	jkt, _ := cnf["jkt"].(string)
	if jkt == "" {
		return &BindingError{oautherror.InvalidToken, "the token's key binding is not supported here"}
	}
	if len(p.Proofs) != 1 { // RFC 9449 §4.3: not more than one DPoP header field
		return &BindingError{oautherror.InvalidDPoPProof, "exactly one DPoP proof is required"}
	}
	if v == nil {
		return errors.New("no DPoP verifier configured")
	}
	_, err := v.ValidateBoundToToken(ctx, dpop.ValidateRequest{
		ProofJWT: p.Proofs[0], Method: p.Method, URL: p.URL, AccessToken: p.Token,
	}, jkt)
	if err != nil && dpop.IsClientFault(err) {
		return &BindingError{oautherror.InvalidDPoPProof, err.Error()}
	}
	return err
}

// DPoPChallenge is WWWAuthenticate under the DPoP scheme, naming the proof
// algorithms accepted (RFC 9449 §7.1).
func DPoPChallenge(errorCode, errorDesc, resourceMetadataURL string) string {
	params := strings.TrimPrefix(WWWAuthenticate(errorCode, errorDesc, resourceMetadataURL), SchemeBearer+" ")
	return SchemeDPoP + " " + params + ", algs=" + httpQuotedString(strings.Join(dpop.AllowedAlgorithms(), " "))
}
