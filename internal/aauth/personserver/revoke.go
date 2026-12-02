package personserver

import (
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/dunglas/httpsfv"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
)

// PathRevoke is the Person Server's revocation endpoint (protocol draft,
// "Token Revocation"), published as revocation_endpoint.
const PathRevoke = "/ps/revoke"

// maxRevokeBody bounds a revocation request: {jti, exp}.
const maxRevokeBody = 8 << 10

// handleRevoke is POST /ps/revoke: a trusted remote Agent Provider revokes
// an agent token it issued (protocol draft, "Token Revocation": agent
// tokens are revoked at their person server only). The caller is the
// verified signer under the jwks_uri scheme, never a parameter: an enabled
// aauth_agent_provider row must name it, else unsupported_iss. The token is
// refused from then on, and every person token issued under it is revoked.
// Repeats are idempotent. The co-hosted Agent Provider sends nothing here:
// its revocations reach the Person Server through the credential rows.
//
// ponytail: agent tokens only; resource tokens, and a 202 for a long
// cascade, come with auth tokens.
func (s *Server) handleRevoke(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	caller := signerID(r)
	var entries []*service.ExternalIssuerEntry
	var err error
	if caller != "" && s.issuers != nil {
		entries, err = s.issuers.ResolveAgentProviders(ctx, caller)
	}
	// A failure to read the rows is ours, and retried: a 403 here would be
	// taken as final and the revocation lost.
	if service.IsIssuerLookupFailure(err) {
		serverError(w, "reading the Agent Provider's issuer row", err)
		return
	}
	if len(entries) == 0 {
		aauth.WriteError(w, http.StatusForbidden, "unsupported_iss", "this Person Server takes revocations only from Agent Providers it trusts")
		return
	}
	var fetchErr error
	keyFor := ed25519Key(ctx, entries, &fetchErr)
	body, _, ok := aauth.VerifySigned(w, r, maxRevokeBody, s.authority, s.now(), "jwks_uri", func(params map[string]any) (aauth.JWK, error) {
		if id, _ := params["id"].(string); id != caller {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidKey, "the signer is not the caller")
		}
		if dwk, _ := params["dwk"].(string); dwk != aauth.AgentMetadataDWK {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidKey, "an Agent Provider signs as %s", aauth.AgentMetadataDWK)
		}
		kid, _ := params["kid"].(string)
		pub, ok := keyFor(kid)
		if fetchErr != nil {
			return aauth.JWK{}, fmt.Errorf("%w: fetching the Agent Provider's keys: %w", aauth.ErrUnavailable, fetchErr)
		}
		if !ok {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidKey, "not a key the Agent Provider publishes")
		}
		return aauth.Ed25519JWK(pub), nil
	})
	if !ok {
		return
	}
	// Counted only once the caller is proven: an unsigned request naming a
	// trusted provider must not spend its budget.
	if ok, wait := s.limits.Allow(ctx, "revoke:"+caller); !ok {
		aauth.WriteRateLimited(w, "rate_limited", wait)
		return
	}
	var req struct {
		JTI string `json:"jti"`
		Exp int64  `json:"exp"`
	}
	if err := json.Unmarshal(body, &req); err != nil || req.JTI == "" || len(req.JTI) > 255 || req.Exp <= 0 {
		aauth.WriteError(w, http.StatusBadRequest, "invalid_request", "the body must be {jti, exp}")
		return
	}
	exp := time.Unix(req.Exp, 0)
	if _, err := s.db.NewRaw(`INSERT INTO aauth_ps_revocations_received (agent_provider, jti, expires_at)
		VALUES (?, ?, ?) ON CONFLICT (agent_provider, jti) DO NOTHING`, caller, req.JTI, exp).Exec(ctx); err != nil {
		serverError(w, "recording a revocation", err)
		return
	}
	if err := s.revokeIssuedUnder(ctx, caller, req.JTI); err != nil {
		serverError(w, "revoking the tokens issued under a revoked agent token", err)
		return
	}
	log.Info().Str("agent_provider", caller).Str("jti", req.JTI).Msg("aauth: person server: agent token revoked by its Agent Provider")
	w.WriteHeader(http.StatusOK)
}

// signerID is the id of the jwks_uri Signature-Key member, unverified: only
// to find which Agent Provider's keys verify the request.
func signerID(r *http.Request) string {
	dict, err := httpsfv.UnmarshalDictionary(r.Header.Values(aauth.HeaderSignatureKey))
	if err != nil {
		return ""
	}
	m, ok := dict.Get(aauth.SignatureLabel)
	item, isItem := m.(httpsfv.Item)
	if !ok || !isItem || item.Params == nil {
		return ""
	}
	id, _ := item.Params.Get("id")
	s, _ := id.(string)
	return s
}

// revokeIssuedUnder revokes the person tokens issued under a remote agent
// token, as their links record.
func (s *Server) revokeIssuedUnder(ctx context.Context, agentProvider, jti string) error {
	var refs []struct {
		ID        string `bun:"id"`
		AccountID string `bun:"account_id"`
		ProjectID string `bun:"project_id"`
	}
	if err := s.db.NewRaw(`SELECT ic.id, ic.account_id, ic.project_id FROM aauth_ps_remote_issued l
		JOIN issued_credentials ic ON ic.jti = l.credential_jti
		WHERE l.agent_provider = ? AND l.agent_jti = ? AND NOT ic.is_revoked`, agentProvider, jti).Scan(ctx, &refs); err != nil {
		return err
	}
	for _, ref := range refs {
		err := s.creds.RevokeCredential(ctx, ref.ID, ref.AccountID, ref.ProjectID, "aauth: agent token revoked by its Agent Provider")
		if err != nil && !errors.Is(err, service.ErrCredentialNotFound) {
			return err
		}
	}
	return nil
}

// remoteRevoked reports whether a remote agent token was revoked here by
// its Agent Provider.
func (s *Server) remoteRevoked(ctx context.Context, agentProvider, jti string) (bool, error) {
	return s.db.NewSelect().Table("aauth_ps_revocations_received").
		Where("agent_provider = ? AND jti = ?", agentProvider, jti).Exists(ctx)
}

// linkRemoteIssued records that credentialJTI was issued under a remote
// agent token, then checks the token was not revoked meanwhile: a
// revocation records itself before it reads the links, and this records
// the link before it reads the revocations, so one of the two sees the
// other. It reports whether the new token stands.
func (s *Server) linkRemoteIssued(ctx context.Context, agentProvider, agentJTI, credentialJTI string, exp time.Time) (bool, error) {
	if _, err := s.db.NewRaw(`INSERT INTO aauth_ps_remote_issued (credential_jti, agent_provider, agent_jti, expires_at)
		VALUES (?, ?, ?, ?)`, credentialJTI, agentProvider, agentJTI, exp).Exec(ctx); err != nil {
		return false, err
	}
	revoked, err := s.remoteRevoked(ctx, agentProvider, agentJTI)
	return !revoked, err
}

// ed25519Key adapts the issuer entries' key lookup for
// aauth.VerifyAgentToken: the rows of the accounts that trust one Agent
// Provider, each with the key set its discovery found, tried in turn. A
// failure to fetch a key set is kept in fetchErr when no row has the key,
// so the caller can answer it as unavailable rather than as a bad key.
func ed25519Key(ctx context.Context, entries []*service.ExternalIssuerEntry, fetchErr *error) func(string) (ed25519.PublicKey, bool) {
	return func(kid string) (ed25519.PublicKey, bool) {
		for _, entry := range entries {
			pub, found, err := entry.Ed25519Key(ctx, kid)
			if found {
				*fetchErr = nil
				return pub, true
			}
			if err != nil {
				*fetchErr = err
			}
		}
		return nil, false
	}
}
