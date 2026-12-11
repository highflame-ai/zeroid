package zeroid

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwk"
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
	// channel-trusted or reserved client, an inactive client, or the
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
// kid, a repeated kid, or more than MaxIdentityClientKeys keys.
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

	jwks, kids, err := validatePublicClientJWKS(req.JWKS)
	if err != nil {
		return nil, err
	}

	project, err := wimseProject(req.WIMSEURI, req.AccountID)
	if err != nil {
		return nil, err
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

	clients, err := s.oauthClientSvc.ListClientsForIdentity(ctx, identity.ID)
	if err != nil {
		return nil, fmt.Errorf("list the identity's clients: %w", err)
	}

	switch len(clients) {
	case 0:
		return nil, fmt.Errorf("%w: the identity has no linked client", ErrClientKeysNotFound)
	case 1:
	default:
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
	client.JWKS = jwks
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
	case c.RegistrationSource != "internal":
		return fmt.Errorf("%w: the client was registered as %q, not through the admin path",
			ErrClientKeysRefused, c.RegistrationSource)
	case c.ChannelTrusted:
		return fmt.Errorf("%w: the client is a trusted approval-channel client", ErrClientKeysRefused)
	case s.oauthClientSvc.IsReservedClientID(c.ClientID):
		return fmt.Errorf("%w: the client id is reserved", ErrClientKeysRefused)
	}

	return nil
}

// wimseProject returns the project segment of a WIMSE URI
// (spiffe://{domain}/{account}/{project}/{type}/{external_id}), checking its
// account segment is account. The store lookup that follows is scoped to both
// anyway; this only finds the project to scope it by.
func wimseProject(uri, account string) (string, error) {
	if err := domain.ValidateWIMSEURI(uri); err != nil {
		return "", fmt.Errorf("%w: %v", ErrClientKeysNotFound, err)
	}

	u, err := url.Parse(uri)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrClientKeysNotFound, err)
	}

	segs := strings.Split(strings.TrimPrefix(u.Path, "/"), "/")
	if len(segs) != 4 || segs[0] != account {
		return "", fmt.Errorf("%w: the WIMSE URI does not name an identity of the account", ErrClientKeysNotFound)
	}

	return segs[1], nil
}

// privateJWKMembers are the JWK members that carry private or symmetric key
// material (RFC 7518 §6.2.2, §6.3.2, §6.4.1).
var privateJWKMembers = []string{"d", "p", "q", "dp", "dq", "qi", "oth", "k"}

// validatePublicClientJWKS checks raw is a JWK Set of 1 to
// MaxIdentityClientKeys public EC or RSA signing keys, each with a distinct
// kid, and returns it re-encoded as parsed (so nothing the parser dropped is
// stored) with the kids.
func validatePublicClientJWKS(raw json.RawMessage) (json.RawMessage, []string, error) {
	var doc struct {
		Keys []map[string]json.RawMessage `json:"keys"`
	}

	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("%w: not a JWK Set", ErrClientKeysInvalid)
	}

	if len(doc.Keys) == 0 || len(doc.Keys) > MaxIdentityClientKeys {
		return nil, nil, fmt.Errorf("%w: a set of 1 to %d keys is required", ErrClientKeysInvalid, MaxIdentityClientKeys)
	}

	// Checked on the raw members, before jwk.Parse: a parser that kept a
	// private member would otherwise have it stored with the client. In any
	// letter case: JSON member names are case-sensitive, but a consumer that
	// is not (or a later parser change) must never meet a "D" as a private
	// scalar.
	for _, k := range doc.Keys {
		for name := range k {
			if slices.Contains(privateJWKMembers, strings.ToLower(name)) {
				return nil, nil, fmt.Errorf("%w: key carries private or symmetric key material (%q)", ErrClientKeysInvalid, name)
			}
		}
	}

	set, err := jwk.Parse(raw)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrClientKeysInvalid, err)
	}

	if set.Len() != len(doc.Keys) {
		return nil, nil, fmt.Errorf("%w: a key could not be parsed", ErrClientKeysInvalid)
	}

	kids := make([]string, 0, set.Len())
	seen := map[string]bool{}

	for i := range set.Len() {
		key, _ := set.Key(i)

		if err := acceptedPublicSigningKey(key, doc.Keys[i]); err != nil {
			return nil, nil, fmt.Errorf("%w: %v", ErrClientKeysInvalid, err)
		}

		kid, ok := key.KeyID()
		if !ok || kid == "" || len(kid) > 128 {
			return nil, nil, fmt.Errorf("%w: every key needs a kid of at most 128 characters", ErrClientKeysInvalid)
		}

		if seen[kid] {
			return nil, nil, fmt.Errorf("%w: kid %q is repeated", ErrClientKeysInvalid, kid)
		}

		seen[kid] = true

		if use, ok := key.KeyUsage(); ok && use != "" && use != "sig" {
			return nil, nil, fmt.Errorf("%w: key use must be sig", ErrClientKeysInvalid)
		}

		kids = append(kids, kid)
	}

	out, err := json.Marshal(set)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %v", ErrClientKeysInvalid, err)
	}

	return out, kids, nil
}

// minRSAKeyBits is the smallest RSA modulus accepted (NIST SP 800-131A).
const minRSAKeyBits = 2048

// acceptedPublicSigningKey admits only the keys a client assertion is
// verified with, by explicit allowlist: EC on P-256 or P-384, or RSA of at
// least minRSAKeyBits. A present alg must name a signature algorithm for that
// key (ES256 for P-256, ES384 for P-384, RS or PS 256/384/512 for RSA), so a
// key cannot be stored with an alg that would be verified another way. raw
// is the key's members as sent; the RSA size is read from n there because
// that is what the verifier will use.
func acceptedPublicSigningKey(key jwk.Key, raw map[string]json.RawMessage) error {
	alg := ""
	if a, ok := key.Algorithm(); ok {
		alg = a.String()
	}

	switch key.KeyType().String() {
	case "EC":
		var crv string
		if err := json.Unmarshal(raw["crv"], &crv); err != nil {
			return errors.New("EC key has no crv")
		}

		want := map[string]string{"P-256": "ES256", "P-384": "ES384"}[crv]
		if want == "" {
			return fmt.Errorf("EC curve %q is not accepted (P-256 or P-384)", crv)
		}

		if alg != "" && alg != want {
			return fmt.Errorf("alg %q does not match an EC %s key (%s)", alg, crv, want)
		}
	case "RSA":
		var n string
		if err := json.Unmarshal(raw["n"], &n); err != nil {
			return errors.New("RSA key has no modulus")
		}

		mod, err := base64.RawURLEncoding.DecodeString(n)
		if err != nil || len(mod) == 0 {
			return errors.New("RSA modulus is not base64url")
		}

		if bits := new(big.Int).SetBytes(mod).BitLen(); bits < minRSAKeyBits {
			return fmt.Errorf("RSA key of %d bits is below %d", bits, minRSAKeyBits)
		}

		switch alg {
		case "", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512":
		default:
			return fmt.Errorf("alg %q is not an RSA signature algorithm", alg)
		}
	default:
		return fmt.Errorf("key type %q is not accepted (EC or RSA)", key.KeyType().String())
	}

	return nil
}
