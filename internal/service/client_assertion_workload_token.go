package service

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/attestation"
	"github.com/highflame-ai/zeroid/pkg/jwks"
)

// Workload-token client authentication: one of the deployment's own services
// authenticates as its seeded client with a token its platform signs for it,
// such as the Kubernetes service-account token projected into its pod, instead
// of a private key. Nothing is generated, stored or rotated per service, so a
// control plane installs the same way in every cell (ADR 0046, amendment
// 2026-12-17; CAP-IDN-038).
//
// It differs from the federated client assertion an agent uses
// (client_assertion_federated.go) in three ways, all deliberate:
//
//   - The issuer is the deployment's, from service_tokens.workload_issuer, never
//     an account's row: no tenant can add, change or disable it.
//   - The client is a registered, seeded client whose token_endpoint_auth_method
//     is workload_token, so it keeps every grant a service client has
//     (client_credentials, the on-behalf exchange, asserted-tenant), and its
//     sub is pinned by config (service_tokens.workload_clients).
//   - The token is NOT single use. A platform reuses one token for minutes (the
//     kubelet refreshes a projected token at 80% of its life) and cannot sign a
//     fresh one per request, while a service mints many tokens in that time:
//     one per tenant on the asserted-tenant grant, one per caller on the
//     on-behalf exchange. Spending it would refuse every mint after the first.
//     What bounds a captured token instead is everything else: it verifies only
//     against this issuer's keys, only for the one configured sub, only with a
//     single aud naming this server, and only while its whole life (iat to exp)
//     is within max_token_age (600 s by default). Replacing a private key that
//     never expires with that is strictly less to steal.

// ClientAuthMethodWorkloadToken is the token_endpoint_auth_method of a client
// that authenticates with its platform's workload token. Only the operator's
// seeding (EnsureClient) may register it; it is not advertised in discovery
// and no tenant-facing registration path accepts it.
const ClientAuthMethodWorkloadToken = "workload_token"

// defaultServiceWorkloadTokenAge is the default cap on a workload token's
// whole lifetime and age: Kubernetes' minimum projected-token lifetime, and the
// default of an account's workload issuer row.
const defaultServiceWorkloadTokenAge = 600 * time.Second

// newServiceWorkloadEntry builds the verifier for the deployment's workload
// issuer. The audiences are this server's issuer and token endpoint (both name
// it, RFC 7523 §3); a token for anything else is refused.
func newServiceWorkloadEntry(serverIssuer string, wi ServiceWorkloadIssuer) (*ExternalIssuerEntry, error) {
	if wi.Issuer == "" || wi.JWKSURI == "" {
		return nil, errors.New("workload issuer needs issuer and jwks_uri")
	}
	maxAge := wi.MaxTokenAge
	if maxAge <= 0 {
		maxAge = defaultServiceWorkloadTokenAge
	}
	server := strings.TrimRight(serverIssuer, "/")
	cfg := domain.ExternalIssuerConfig{
		Issuer:                wi.Issuer,
		JWKSURI:               wi.JWKSURI,
		Audience:              server + "/oauth2/token",
		Audiences:             []string{serverIssuer},
		Kind:                  domain.IssuerKindWorkload,
		MaxTokenAge:           maxAge,
		AllowPrivateEndpoints: wi.AllowPrivateEndpoints,
	}
	cfg.Defaults() // the asymmetric algorithm allow-list and the JWKS refresh interval
	client, err := jwks.New(wi.JWKSURI,
		jwks.WithHTTPClient(attestation.NewSSRFGuardedHTTPClient(wi.AllowPrivateEndpoints)),
		jwks.WithRefreshInterval(cfg.JWKSCacheTTL))
	if err != nil {
		return nil, err
	}
	return &ExternalIssuerEntry{Config: cfg, JWKS: client}, nil
}

// workloadTokenRefused is the answer to every workload-token client
// authentication that fails on the request: the generic one an unknown client
// gets. The reason goes to the log, as for an agent's federated assertion.
func workloadTokenRefused(clientID, reason string, cause error) error {
	log.Info().Str("client_id", clientID).Str("reason", reason).Err(cause).
		Msg("workload-token client authentication refused")
	return oauthUnauthorized("invalid client credentials", cause)
}

// verifyWorkloadTokenClient authenticates client, registered for
// workload_token, by the client_assertion its platform signed: the
// deployment's workload issuer's signature, an algorithm on the allow-list,
// iss equal to that issuer, exactly one aud naming this server, sub equal to
// the client's configured subject, and exp, iat and the whole lifetime within
// max_token_age. See the file comment for why it is not single use.
func (s *OAuthService) verifyWorkloadTokenClient(
	ctx context.Context, client *domain.OAuthClient, clientID, assertion, assertionType string,
) error {
	if assertionType != clientAssertionTypeJWTBearer {
		return workloadTokenRefused(clientID, "client_assertion_type is not jwt-bearer", nil)
	}
	if assertion == "" {
		return workloadTokenRefused(clientID, "no client_assertion", nil)
	}
	// Seeding is the only way to register this method; re-checked so a row
	// written any other way cannot use it.
	if client == nil || client.RegistrationSource != domain.RegistrationSourceSeed {
		return workloadTokenRefused(clientID, "client was not registered by seeding", nil)
	}
	// Reserved, so no tenant could have registered the name, and so the
	// federated agent path never captures it (clientCredentials).
	if !s.isReservedClientID(client.ClientID) {
		return workloadTokenRefused(clientID, "client id is not reserved", nil)
	}
	cfg := s.serviceTokenCfg()
	if cfg == nil || cfg.workload == nil {
		return workloadTokenRefused(clientID, "no service_tokens.workload_issuer is configured", nil)
	}
	subject := cfg.workloadSubjects[client.ClientID]
	if subject == "" {
		return workloadTokenRefused(clientID, "client has no service_tokens.workload_clients subject", nil)
	}
	// An authorization grant typed oauth-wag+jwt is never client
	// authentication (RFC 8725 §3.11).
	if isWAGAssertion(assertion) {
		return workloadTokenRefused(clientID, "a workload authorization grant is not a client assertion", nil)
	}

	entry := cfg.workload
	verified, err := validateExternalAssertion(ctx, assertion, entry, "client_assertion", requirePlainSub)
	if err != nil {
		var oe *OAuthError
		if errors.As(err, &oe) && oe.HTTPStatus >= http.StatusInternalServerError {
			// The issuer's keys could not be loaded: a server-side failure,
			// so the service retries. The detail names the issuer; log it.
			log.Warn().Str("client_id", clientID).Err(err).
				Msg("workload-token client authentication could not be verified")
			return &OAuthError{Code: oe.Code, Description: federatedAuthUnavailable, HTTPStatus: oe.HTTPStatus, err: err}
		}
		return workloadTokenRefused(clientID, errorDescription(err), err)
	}

	// One aud, naming this server. A token minted for several audiences, or
	// for a broad one such as the cluster's API server, is refused.
	aud, _ := verified.Audience()
	if len(aud) != 1 || !s.acceptedClientAssertionAudiences()[aud[0]] {
		return workloadTokenRefused(clientID, "aud must be exactly this server's issuer or token endpoint", nil)
	}
	if sub, _ := verified.Subject(); sub != subject {
		return workloadTokenRefused(clientID, fmt.Sprintf("sub %q is not the client's subject", sub), nil)
	}
	// The whole lifetime, not only the age: a long-lived token is refused at
	// any point in its life. validateExternalAssertion required exp and iat.
	exp, _ := verified.Expiration()
	iat, _ := verified.IssuedAt()
	if exp.Sub(iat) > entry.Config.MaxTokenAge {
		return workloadTokenRefused(clientID, fmt.Sprintf("lifetime exceeds %s", entry.Config.MaxTokenAge), nil)
	}
	return nil
}
