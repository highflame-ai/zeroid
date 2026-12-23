package service

import (
	"context"

	"github.com/lestrrat-go/jwx/v4/jwt"
)

// CallerClass is the kind of caller that authenticated to the introspection
// (RFC 7662) or revocation (RFC 7009) endpoint.
type CallerClass int

const (
	// CallerAnonymous presented no client credential of any kind.
	CallerAnonymous CallerClass = iota
	// CallerPublic is a registered public client that presented its
	// client_id alone. A client_id is a name, not a proof (RFC 6749 §2.1).
	CallerPublic
	// CallerConfidential proved its identity with a client secret or an
	// RFC 7523 client assertion.
	CallerConfidential
	// CallerTrustedService is an internal service the embedding server
	// vouched for (TrustedServiceValidator) and named in the introspection
	// allowlist (SetInspectionTrustedServices). Introspection only.
	CallerTrustedService
)

// ClientAuthResult says who authenticated: the class, and the client id or
// the trusted service's name.
type ClientAuthResult struct {
	Class    CallerClass
	ClientID string
	Service  string
}

// classifyVerifiedClient derives the class of a caller whose credentials
// verifyPresentedClientAuth has just accepted. It mirrors that function's
// branches: an assertion or a secret is a proof, a client_id alone names a
// public client, nothing at all is anonymous.
func classifyVerifiedClient(clientID, clientSecret, assertion, assertionType string) ClientAuthResult {
	switch {
	case clientAssertionPresented(assertion, assertionType):
		if clientID == "" {
			clientID, _ = ClientIDFromAssertion(assertion)
		}
		return ClientAuthResult{Class: CallerConfidential, ClientID: clientID}
	case clientID == "" && clientSecret == "":
		return ClientAuthResult{Class: CallerAnonymous}
	case clientSecret == "":
		return ClientAuthResult{Class: CallerPublic, ClientID: clientID}
	default:
		return ClientAuthResult{Class: CallerConfidential, ClientID: clientID}
	}
}

// PresentsPublicClient reports whether these credentials identify a public
// client: a client_id with no secret and no assertion.
func PresentsPublicClient(clientID, clientSecret, assertion, assertionType string) bool {
	return classifyVerifiedClient(clientID, clientSecret, assertion, assertionType).Class == CallerPublic
}

// SetLegacyPublicClientInspection restores the earlier handling of a public
// client on introspection and revocation (no refusal, no own-token or DPoP
// rule, "none" in metadata). Off by default; anonymous and confidential
// callers are the same either way.
func (s *OAuthService) SetLegacyPublicClientInspection(legacy bool) {
	s.legacyPublicClientInspection.Store(legacy)
}

// LegacyPublicClientInspection reports the setting above. False on a nil
// service.
func (s *OAuthService) LegacyPublicClientInspection() bool {
	return s != nil && s.legacyPublicClientInspection.Load()
}

// SetInspectionTrustedServices names the services, as the
// TrustedServiceValidator reports them, that may introspect without client
// credentials. The validator alone opens nothing. Empty admits none.
func (s *OAuthService) SetInspectionTrustedServices(names []string) {
	m := make(map[string]bool, len(names))
	for _, n := range names {
		if n != "" {
			m[n] = true
		}
	}
	s.inspectionTrustedServices.Store(&m)
}

// inspectionTrustedService returns the vouched-for service name when the
// current request comes from a service on the introspection allowlist.
func (s *OAuthService) inspectionTrustedService(ctx context.Context) (string, bool) {
	allowed := s.inspectionTrustedServices.Load()
	v := s.trustedServiceValidator
	if allowed == nil || len(*allowed) == 0 || v == nil {
		return "", false
	}
	name, err := v(ctx)
	if err != nil || !(*allowed)[name] {
		return "", false
	}
	return name, true
}

// IntrospectionRequest is an RFC 7662 request: the token and whatever client
// authentication the caller presented.
type IntrospectionRequest struct {
	Token               string
	ClientID            string
	ClientSecret        string
	ClientAssertion     string
	ClientAssertionType string
}

// IntrospectForCaller authenticates the caller, then introspects. An
// allowlisted trusted service presenting no client credential is accepted; a
// public client is refused with invalid_client (RFC 7662 §2.1) unless the
// legacy setting is on. Anonymous and confidential callers are unchanged.
func (s *OAuthService) IntrospectForCaller(ctx context.Context, req IntrospectionRequest) (map[string]any, error) {
	inactive := map[string]any{"active": false}

	var caller ClientAuthResult
	noCredential := req.ClientID == "" && req.ClientSecret == "" &&
		!clientAssertionPresented(req.ClientAssertion, req.ClientAssertionType)
	if name, ok := s.inspectionTrustedService(ctx); ok && noCredential {
		caller = ClientAuthResult{Class: CallerTrustedService, Service: name}
	} else {
		var err error
		caller, err = s.VerifyPresentedClientAuth(ctx, req.ClientID, req.ClientSecret, req.ClientAssertion, req.ClientAssertionType)
		if err != nil {
			return nil, err
		}
	}

	legacy := s.legacyPublicClientInspection.Load()
	if !legacy && caller.Class == CallerPublic {
		return nil, oauthUnauthorized(
			"public clients cannot use token introspection; authenticate as a confidential client", nil)
	}

	result, err := s.Introspect(ctx, req.Token)
	if err != nil {
		return inactive, nil
	}
	return result, nil
}

// dpopBindingSatisfied reports whether a token bound to jkt (RFC 9449 §6) may
// be reached with a proof whose key has thumbprint presented. An unbound
// token (jkt empty) always may.
func dpopBindingSatisfied(jkt, presented string) bool {
	return jkt == "" || jkt == presented
}

// cnfThumbprint returns the jkt member of a cnf claim value, or "".
func cnfThumbprint(cnf any) string {
	m, ok := cnf.(map[string]any)
	if !ok {
		return ""
	}
	jkt, _ := m["jkt"].(string)
	return jkt
}

// tokenThumbprint returns a verified token's cnf.jkt, or "".
func tokenThumbprint(parsed jwt.Token) string {
	if parsed == nil {
		return ""
	}
	cnf, err := jwt.Get[any](parsed, "cnf")
	if err != nil {
		return ""
	}
	return cnfThumbprint(cnf)
}
