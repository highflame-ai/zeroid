package zeroid

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/service"
)

// MaxIdentityClientKeys bounds the keys one SetIdentityClientKeys call may
// register. Two cover a rotation (current and next); the rest is headroom.
const MaxIdentityClientKeys = 4

// IdentityClientKeys is the input to Server.SetIdentityClientKeys.
type IdentityClientKeys struct {
	// AccountID is the tenant the identity must be in. The identity is found
	// only there: a WIMSE URI naming another account is not found.
	AccountID string
	// WIMSEURI names the identity (its token subject).
	WIMSEURI string
	// JWKS is the client's new public key set (RFC 7517), replacing whatever
	// key material or secret the client had.
	JWKS json.RawMessage
	// Check, when set, runs on the identity and its one linked client after
	// ZeroID's own checks and before anything is written. A non-nil error
	// refuses the change and is returned wrapped in ErrClientKeysRefused.
	// It is where a deployer narrows which clients may be re-keyed this way.
	// It must only read its arguments: the client it is given is the row
	// that is then written, so a change made here would be stored too.
	Check func(identity *domain.Identity, client *domain.OAuthClient) error
}

// Errors returned by SetIdentityClientKeys. Each is matched with errors.Is.
var (
	// ErrClientKeysNotFound: no active identity with that WIMSE URI in the
	// account, or it has no linked client.
	ErrClientKeysNotFound = errors.New("identity or its client not found")
	// ErrClientKeysInvalid: the key set is not an acceptable public key set.
	ErrClientKeysInvalid = errors.New("invalid client key set")
	// ErrClientKeysRefused: the identity or client may not be re-keyed this
	// way (several linked clients, a seeded, dynamic, self-asserted,
	// channel-trusted, identity-key or reserved client, an inactive client, or the
	// deployer's Check).
	ErrClientKeysRefused = errors.New("client may not be re-keyed")
	// ErrClientKeysConflict: the client changed between this call's read and
	// its write (a concurrent re-key or secret rotation). Nothing was
	// written; the caller may retry.
	ErrClientKeysConflict = errors.New("client changed concurrently")
)

// SetIdentityClientKeys switches the one OAuth client linked to an identity to
// private_key_jwt (RFC 7523 §2.2) with the given public keys, and deletes any
// client_secret it held, in one write. The client_id, scopes, grant types and
// identity link are unchanged, so tokens it gets carry the same claims as
// before; only how the client authenticates changes.
//
// It is for a deployer that lets a workload enroll its own key: the workload
// generates the key pair and presents only the public half, and the deployer
// has authenticated the workload some other way (a one-time join token, or
// its current credential). It is not exposed over HTTP; the deployer decides
// who may call it and narrows the clients through Check.
//
// Calling it again replaces the key set, which is how a key is rotated: the
// set {current, next}, then {next}. The keys must be public: a set carrying
// private or symmetric key material is refused, and so is a key without a
// kid, a repeated kid, a kid equal to the identity's id, or more than
// MaxIdentityClientKeys keys. The key checks are the ones every client key set
// gets (service.OAuthClientService.ValidatePrivateKeyJWTSet).
//
// Only a client registered through the admin path (registration source
// "internal") and linked to an active identity in AccountID is re-keyed. A
// seeded client belongs to the operator's configuration (EnsureClient would
// rewrite it on the next start), a dynamic one to whoever holds its
// registration token, and a self-asserted one has no row to write.
func (s *Server) SetIdentityClientKeys(ctx context.Context, req IdentityClientKeys) (*domain.OAuthClient, error) {
	if req.AccountID == "" || req.WIMSEURI == "" {
		return nil, fmt.Errorf("%w: account and WIMSE URI are required", ErrClientKeysNotFound)
	}

	// Checked before anything is looked up or Check runs.
	kids, err := checkClientKeySet(s.oauthClientSvc, req.JWKS)
	if err != nil {
		return nil, err
	}

	project, err := domain.WIMSEURIProject(req.WIMSEURI, req.AccountID)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrClientKeysNotFound, err)
	}

	identity, err := s.identitySvc.GetIdentityByWIMSEURI(ctx, req.WIMSEURI, req.AccountID, project)
	if errors.Is(err, service.ErrIdentityNotFound) {
		return nil, fmt.Errorf("%w: no identity with that WIMSE URI in the account", ErrClientKeysNotFound)
	}

	if err != nil {
		return nil, fmt.Errorf("look up identity: %w", err)
	}

	if identity.AccountID != req.AccountID || identity.Status != domain.IdentityStatusActive {
		return nil, fmt.Errorf("%w: identity is not active in the account", ErrClientKeysNotFound)
	}

	// A key set of one P-256 key whose kid is the identity's id is the shape
	// of a credential binding's client, and the identity key sync adopts an
	// unmarked client of that shape and overwrites its keys
	// (postgres.bindingClientShapeSQL). Refused for any set, so no key
	// written here is ever taken for the identity's.
	if slices.Contains(kids, identity.ID) {
		return nil, fmt.Errorf("%w: a kid may not be the identity's id", ErrClientKeysInvalid)
	}

	clients, err := s.oauthClientSvc.ListClientsForIdentity(ctx, identity.ID)
	if err != nil {
		return nil, fmt.Errorf("list the identity's clients: %w", err)
	}

	if len(clients) == 0 {
		return nil, fmt.Errorf("%w: the identity has no linked client", ErrClientKeysNotFound)
	}

	if len(clients) > 1 {
		// Which one would be meant is a guess; refusing keeps a second client
		// (and its secret) from surviving a re-key the caller thinks is total.
		return nil, fmt.Errorf("%w: the identity has %d linked clients", ErrClientKeysRefused, len(clients))
	}

	client := clients[0]
	if err := s.rekeyableClient(client); err != nil {
		return nil, err
	}

	if req.Check != nil {
		if err := req.Check(identity, client); err != nil {
			return nil, fmt.Errorf("%w: %v", ErrClientKeysRefused, err)
		}
	}

	read := client.UpdatedAt

	client.TokenEndpointAuthMethod = "private_key_jwt"
	client.JWKS = req.JWKS
	client.JWKSURI = ""
	client.ClientSecret = ""
	client.ClientSecretExpiresAt = nil
	client.UpdatedAt = time.Now()

	// Written only if the row is as it was read: a full-row write racing
	// another re-key or a secret rotation would otherwise let the later one
	// put back what the earlier replaced (a deleted secret, an old key set).
	if err := s.oauthClientSvc.UpdateClientIfUnmodified(ctx, client, read); err != nil {
		if errors.Is(err, service.ErrOAuthClientConflict) {
			return nil, fmt.Errorf("%w: retry", ErrClientKeysConflict)
		}

		if errors.Is(err, service.ErrOAuthClientNotFound) {
			return nil, fmt.Errorf("%w: the client was deleted", ErrClientKeysNotFound)
		}

		return nil, fmt.Errorf("update client: %w", err)
	}

	// Tokens the client got with its previous credential stop working now,
	// not at their expiry: the point of a re-key is often that the old
	// credential may be in someone else's hands. The keys are already
	// written, so a failure here is logged, not returned: the re-key itself
	// happened, and a caller retrying it would only re-key again.
	revoked, err := s.credentialSvc.RevokeAllActiveForIdentity(ctx, identity.ID, "client_rekeyed")
	if err != nil {
		log.Error().Err(err).Str("client_id", client.ClientID).Str("identity_id", identity.ID).
			Msg("client re-keyed, but revoking its outstanding tokens failed; they last until they expire")
	}

	log.Info().Str("client_id", client.ClientID).Str("identity_id", identity.ID).
		Strs("kids", kids).Int64("tokens_revoked", revoked).Msg("client re-keyed to private_key_jwt")

	return client, nil
}

// rekeyableClient refuses the clients SetIdentityClientKeys never rewrites.
func (s *Server) rekeyableClient(c *domain.OAuthClient) error {
	switch {
	case !c.IsActive:
		return fmt.Errorf("%w: the client is not active", ErrClientKeysRefused)
	case c.RegistrationSource != domain.RegistrationSourceInternal:
		return fmt.Errorf("%w: the client was registered as %q, not through the admin path",
			ErrClientKeysRefused, c.RegistrationSource)
	case c.UsesIdentityKey:
		// A credential binding's client authenticates with its identity's
		// current key and is rewritten with every change of that key; keys
		// written here would be ignored, then overwritten.
		return fmt.Errorf("%w: the client authenticates with its identity's key", ErrClientKeysRefused)
	case c.ChannelTrusted:
		return fmt.Errorf("%w: the client is a trusted approval-channel client", ErrClientKeysRefused)
	case s.oauthClientSvc.IsReservedClientID(c.ClientID):
		return fmt.Errorf("%w: the client id is reserved", ErrClientKeysRefused)
	}

	return nil
}

// maxClientKeyIDLen bounds a kid in a SetIdentityClientKeys key set.
const maxClientKeyIDLen = 128

// checkClientKeySet applies the key checks every client key set gets
// (ValidatePrivateKeyJWTSet: public signing keys, one of which the crypto profile
// accepts), then
// SetIdentityClientKeys' own: a set of 1 to MaxIdentityClientKeys keys, each
// with a distinct kid of at most maxClientKeyIDLen characters. It returns the
// kids.
func checkClientKeySet(clients *service.OAuthClientService, raw json.RawMessage) ([]string, error) {
	if err := clients.ValidatePrivateKeyJWTSet(raw); err != nil {
		return nil, fmt.Errorf("%w: %v", ErrClientKeysInvalid, err)
	}

	var doc struct {
		Keys []struct {
			KID *string `json:"kid"`
		} `json:"keys"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, fmt.Errorf("%w: not a JWK Set", ErrClientKeysInvalid)
	}

	if len(doc.Keys) == 0 || len(doc.Keys) > MaxIdentityClientKeys {
		return nil, fmt.Errorf("%w: a set of 1 to %d keys is required", ErrClientKeysInvalid, MaxIdentityClientKeys)
	}

	kids := make([]string, 0, len(doc.Keys))

	for _, k := range doc.Keys {
		switch {
		case k.KID == nil || *k.KID == "" || len(*k.KID) > maxClientKeyIDLen:
			return nil, fmt.Errorf("%w: every key needs a kid of at most %d characters", ErrClientKeysInvalid, maxClientKeyIDLen)
		case slices.Contains(kids, *k.KID):
			return nil, fmt.Errorf("%w: kid %q is repeated", ErrClientKeysInvalid, *k.KID)
		}

		kids = append(kids, *k.KID)
	}

	return kids, nil
}
