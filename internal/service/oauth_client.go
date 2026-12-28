package service

import (
	"context"
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"
	"github.com/lestrrat-go/jwx/v4/jwk"
	"github.com/rs/zerolog/log"
	"golang.org/x/crypto/bcrypt"
	"golang.org/x/text/cases"
	"golang.org/x/text/unicode/norm"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/internal/store/postgres"
)

// ErrOAuthClientNotFound is returned when a client lookup fails.
var ErrOAuthClientNotFound = errors.New("oauth client not found")

// ErrOAuthClientConflict is returned when a client changed between a caller's
// read and its credential write (a concurrent re-key or secret rotation). The
// write did not happen; the caller may read again and retry.
var ErrOAuthClientConflict = errors.New("oauth client changed concurrently")

// ErrOAuthClientAlreadyExists is returned when a client with the same client_id already exists.
var ErrOAuthClientAlreadyExists = errors.New("oauth client already exists")

// ErrLinkedIdentityNotInTenant is returned when the identity a new client
// links to left the tenant it was checked in before the client was written
// (a concurrent move to another project).
var ErrLinkedIdentityNotInTenant = errors.New("identity_id not found in this tenant")

// ErrInvalidClientSecret is returned when secret verification fails.
var ErrInvalidClientSecret = errors.New("invalid client secret")

// ErrInvalidClientMetadata marks a registration failure caused by the CALLER's
// metadata rather than by the server. Handlers map it to 400 (RFC 7591 calls
// the DCR equivalent invalid_client_metadata); without it every validation
// failure in RegisterClient surfaces as a 500, telling the client its own bad
// input was our fault and burying the actionable message in a server log.
var ErrInvalidClientMetadata = errors.New("invalid client metadata")

// ErrReservedClientID is returned when a registration names a client id the
// deployment reserved for its operator (ReservedClientIDsConfig). It wraps
// ErrInvalidClientMetadata, so a handler that maps that to 400 refuses it too.
var ErrReservedClientID = fmt.Errorf("%w: client_id is reserved", ErrInvalidClientMetadata)

// OAuthClientService manages OAuth2 client registration.
type OAuthClientService struct {
	repo *postgres.OAuthClientRepository
	// allowPrivateNotificationEndpoints relaxes the SSRF guard on
	// client_notification_endpoint registration when true. Defaults to
	// false (production-safe). Flipped via SetAllowPrivateNotificationEndpoints
	// in test / single-tenant dev deployments that need to register
	// loopback-style endpoints like https://localhost:9000/.
	allowPrivateNotificationEndpoints bool
	// allowPrivateJWKSEndpoints relaxes the transport requirement on a
	// registered client's `jwks_uri`: with it set, a plaintext http:// URL
	// (typically a loopback test fixture) is accepted at registration. Defaults
	// to false (production-safe), where jwks_uri MUST be absolute https. Set
	// from ClientAuth.AllowPrivateJWKSEndpoints, the same flag that relaxes the
	// SSRF guard on the fetch itself — the two must move together, since an
	// http loopback URL is useless if the dialer refuses loopback.
	allowPrivateJWKSEndpoints bool
	profile                   jwtalg.Profile
	// reservedNames and reservedPrefixes are the client ids only operator
	// seeding may register (ReservedClientIDsConfig), lowercased.
	reservedNames    map[string]struct{}
	reservedPrefixes []string
	// bcryptSecrets keeps writing bcrypt hashes of client secrets and
	// registration access tokens, as builds before SHA-256 support did, and
	// skips the upgrade of existing ones. Off (the zero value) means SHA-256.
	// Verification accepts both formats either way.
	bcryptSecrets bool
	// absentTokenHash is checked in place of the registration access token of a
	// client that does not exist, so that a miss takes as long as a wrong token.
	// Only a bcrypt hash takes long enough to need it: empty under SHA-256.
	absentTokenHash string
}

// SetBcryptClientSecrets keeps bcrypt storage of client secrets and
// registration access tokens, for deployments
// that must stay able to roll back past SHA-256 support. Set from
// ClientAuth.BcryptClientSecrets.
func (s *OAuthClientService) SetBcryptClientSecrets(on bool) {
	s.bcryptSecrets = on
	s.absentTokenHash = ""
	if on {
		s.absentTokenHash, _ = s.hashNewSecret("", dcrBcryptCost) // fails only for an input over 72 bytes
	}
}

// hashNewSecret is the stored form of a freshly generated secret: SHA-256, or
// bcrypt at the caller's cost when bcrypt storage is kept.
func (s *OAuthClientService) hashNewSecret(secret string, bcryptCost int) (string, error) {
	if !s.bcryptSecrets {
		return hashClientSecret(secret), nil
	}
	h, err := bcrypt.GenerateFromPassword([]byte(secret), bcryptCost)
	if err != nil {
		return "", fmt.Errorf("failed to hash client secret: %w", err)
	}
	return string(h), nil
}

// SetReservedClientIDs reserves client ids for operator seeding: names match
// whole, prefixes match the start, both compared as ReservedClientIDKey. Set from
// ReservedClientIDsConfig in server.go.
func (s *OAuthClientService) SetReservedClientIDs(names, prefixes []string) {
	s.reservedNames = make(map[string]struct{}, len(names))
	// An entry that normalises to nothing is skipped: as a prefix it would
	// reserve every id. Config.Validate refuses one before it gets here.
	for _, n := range names {
		if k := ReservedClientIDKey(n); k != "" {
			s.reservedNames[k] = struct{}{}
		}
	}
	s.reservedPrefixes = nil
	for _, p := range prefixes {
		if k := ReservedClientIDKey(p); k != "" {
			s.reservedPrefixes = append(s.reservedPrefixes, k)
		}
	}
}

// ReservedClientIDKey is the form reserved ids are compared in: surrounding space
// and invisible format characters (zero-width space and joiners, soft hyphen,
// bidi marks) removed, case folded, and Unicode compatibility forms
// normalised (NFKC), so "Billing", "ｂｉｌｌｉｎｇ" and "bil\u200bling" all
// compare equal to "billing". Letters from different scripts that merely look
// alike (Cyrillic "а" for Latin "a") stay distinct: a resource server compares
// client_id byte for byte, so such an id never reads as the reserved one.
func ReservedClientIDKey(id string) string {
	id = strings.Map(func(r rune) rune {
		if unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, id)
	id = norm.NFKC.String(cases.Fold().String(norm.NFKC.String(id)))
	return strings.TrimSpace(id)
}

// IsReservedClientID reports whether clientID is reserved for operator
// seeding. Both sides are compared as ReservedClientIDKey, so an id differing from
// a reserved one only in case, surrounding space, invisible characters or
// Unicode compatibility forms is reserved too.
func (s *OAuthClientService) IsReservedClientID(clientID string) bool {
	id := ReservedClientIDKey(clientID)
	if _, ok := s.reservedNames[id]; ok {
		return true
	}
	for _, p := range s.reservedPrefixes {
		if strings.HasPrefix(id, p) {
			return true
		}
	}
	return false
}

// NewOAuthClientService creates a new OAuthClientService.
func NewOAuthClientService(repo *postgres.OAuthClientRepository) *OAuthClientService {
	return &OAuthClientService{repo: repo}
}

// SetAllowPrivateNotificationEndpoints toggles the SSRF guard on
// client_notification_endpoint registration. Production must keep this false
// (the default). Tests + single-tenant dev deployments needing loopback
// endpoints flip to true. Mirrors BackchannelServiceConfig's same-named
// field; both should be set from the same source in server.go.
func (s *OAuthClientService) SetAllowPrivateNotificationEndpoints(allow bool) {
	s.allowPrivateNotificationEndpoints = allow
}

// SetAllowPrivateJWKSEndpoints toggles the https requirement on a registered
// `jwks_uri`. Production must keep this false (the default): the key set at
// that URL decides who may authenticate as the client, so over cleartext anyone
// on the path can substitute it. Test and single-tenant dev deployments serving
// key sets from a loopback listener flip it to true. Wired from
// ClientAuth.AllowPrivateJWKSEndpoints in server.go, alongside the SSRF guard
// the same flag relaxes.
func (s *OAuthClientService) SetAllowPrivateJWKSEndpoints(allow bool) {
	s.allowPrivateJWKSEndpoints = allow
}

// SetCryptoProfile makes the service refuse an inline jwks without a key p
// accepts, which no client could sign in with. Set from keys.crypto_profile.
func (s *OAuthClientService) SetCryptoProfile(p jwtalg.Profile) { s.profile = p }

// keyRules are the key-material rules for clients registered here.
func (s *OAuthClientService) keyRules() keyMaterialRules {
	return keyMaterialRules{allowPrivateEndpoints: s.allowPrivateJWKSEndpoints, profile: s.profile}
}

// RegisterClientRequest holds all fields for creating an OAuth2 client.
// Confidential clients get a generated secret, stored SHA-256-hashed; public clients have none.
type RegisterClientRequest struct {
	ClientID                string
	Name                    string
	Description             string
	Confidential            bool
	TokenEndpointAuthMethod string
	GrantTypes              []string
	Scopes                  []string
	RedirectURIs            []string
	AccessTokenTTL          int
	RefreshTokenTTL         int
	JWKSURI                 string
	JWKS                    json.RawMessage
	SoftwareID              string
	SoftwareVersion         string
	Contacts                []string
	Metadata                json.RawMessage
	// AllowReservedClientID lets this registration take a reserved client id,
	// and records the row as seeded (RegistrationSourceSeed). Only the
	// operator's seeding path (Server.EnsureClient) sets it; every
	// tenant-reachable registration leaves it false and is refused a
	// reserved id.
	AllowReservedClientID bool

	// IdentityID optionally binds this OAuth client to an agent identity.
	// When set, authorization_code and refresh_token grants issued through
	// this client gate on the linked identity's expires_at + status (fail-
	// closed) and propagate the link to refresh_tokens.identity_id for
	// downstream rotation checks, and the link decides the identity and
	// tenant client_credentials and ID-JAG tokens are minted for (see
	// OAuthService.clientCredentials and deriveIDJAGTenant). Tenant-scoped
	// IDOR validation happens at the handler boundary before this struct is
	// built. Empty = plain human-session client.
	IdentityID string
	// IdentityAccountID and IdentityProjectID are the tenant IdentityID was
	// checked in. When set, the insert locks the identity FOR SHARE there and
	// is refused (ErrLinkedIdentityNotInTenant) if it has moved since.
	IdentityAccountID string
	IdentityProjectID string
	// UsesIdentityKey registers a client with no key of its own: it
	// authenticates with the current public key of the identity IdentityID
	// names, and JWKS is a copy of that key (domain.OAuthClient
	// UsesIdentityKey). Requires IdentityID, private_key_jwt and no JWKSURI.
	// Only a credential binding sets it.
	UsesIdentityKey bool

	// CIBA ping/push endpoint. Must be HTTPS when non-empty; validated at registration.
	ClientNotificationEndpoint string
	// CIBA Core §10 token delivery mode: "poll" (default), "ping", or "push".
	// Validated against the domain enum at registration.
	BackchannelTokenDeliveryMode string
}

// RegisterClient creates a new OAuth2 client.
//
// If req.Confidential is true, a client_secret is generated and SHA-256-hashed;
// the plain-text secret is returned (shown once only). For public clients the
// returned secret string is empty.
//
// Identity link is resolved at token issuance time (client_credentials grant),
// not at registration time — matching industry standard (Auth0, Okta).
func (s *OAuthClientService) RegisterClient(ctx context.Context, req RegisterClientRequest) (*domain.OAuthClient, string, error) {
	if req.ClientID == "" || req.Name == "" {
		return nil, "", fmt.Errorf("clientID and name are required")
	}
	// '#' is reserved for federated client ids (<iss>#<sub>, see
	// federatedClientID), so no registered client can carry one: a registered
	// client_id equal to some issuer's <iss>#<sub> would put one client_id on
	// tokens for two different clients.
	if strings.Contains(req.ClientID, "#") {
		return nil, "", fmt.Errorf("%w: client_id must not contain '#'", ErrInvalidClientMetadata)
	}
	// A reserved id names one of the deployment's own clients, which resource
	// servers recognise by that name. Whoever registered it first would own
	// it, so only the operator's seeding path may (ReservedClientIDsConfig).
	if !req.AllowReservedClientID && s.IsReservedClientID(req.ClientID) {
		return nil, "", ErrReservedClientID
	}
	// CIBA Core §4: client_notification_endpoint MUST be an HTTPS URL when
	// supplied. Reject http:// / non-URL values at registration so a faulty
	// client cannot lead the server to POST credentials over plaintext. The
	// SSRF guard (resolved-IP check against private ranges) also fires here
	// unless allowPrivateNotificationEndpoints is set for test/dev.
	if req.ClientNotificationEndpoint != "" {
		if err := validateNotificationEndpoint(ctx, req.ClientNotificationEndpoint, s.allowPrivateNotificationEndpoints); err != nil {
			return nil, "", err
		}
	}

	// CIBA Core §10: validate the declared delivery mode. ping/push require
	// a registered notification endpoint — refuse the registration outright
	// rather than letting it fail at bc-authorize time. Empty defaults to "poll".
	deliveryMode := req.BackchannelTokenDeliveryMode
	if deliveryMode == "" {
		deliveryMode = string(domain.BackchannelNotificationPoll)
	}
	if !domain.IsValidBackchannelDeliveryMode(deliveryMode) {
		return nil, "", fmt.Errorf("invalid backchannel_token_delivery_mode %q", deliveryMode)
	}
	if (deliveryMode == string(domain.BackchannelNotificationPing) || deliveryMode == string(domain.BackchannelNotificationPush)) &&
		req.ClientNotificationEndpoint == "" {
		return nil, "", fmt.Errorf("backchannel_token_delivery_mode=%s requires client_notification_endpoint", deliveryMode)
	}

	var plainSecret string
	var hashedSecret string
	var clientType string
	var authMethod string

	if req.Confidential {
		secret, err := generateSecureToken(32)
		if err != nil {
			return nil, "", fmt.Errorf("failed to generate client_secret: %w", err)
		}
		hashed, err := s.hashNewSecret(secret, bcrypt.DefaultCost)
		if err != nil {
			return nil, "", err
		}
		plainSecret = secret
		hashedSecret = hashed
		clientType = "confidential"
		authMethod = "client_secret_basic"
	} else {
		clientType = "public"
		authMethod = "none"
	}

	if req.TokenEndpointAuthMethod != "" {
		authMethod = req.TokenEndpointAuthMethod
	}
	// Validate the auth method against the allow-list BEFORE it is persisted
	// (zeroid#206 scope item 3). Until this check, any string whatsoever was
	// stored verbatim, which is how `private_key_jwt` came to be accepted at
	// registration by a server that could not enforce it — a typo like
	// "private-key-jwt" landed just as silently and left the client
	// unauthenticatable with no error at any point.
	if authMethod == ClientAuthMethodWorkloadToken {
		// Seeding only: no tenant-reachable registration may create a client
		// that authenticates with the deployment's own workload issuer.
		if !req.AllowReservedClientID {
			return nil, "", fmt.Errorf("%w: token_endpoint_auth_method %q is not supported",
				ErrInvalidClientMetadata, authMethod)
		}
		if !s.IsReservedClientID(req.ClientID) {
			return nil, "", fmt.Errorf("%w: a %s client's id must be reserved (reserved_client_ids)",
				ErrInvalidClientMetadata, authMethod)
		}
		if err := validateWorkloadTokenClient(req.Confidential, req.JWKS, req.JWKSURI, req.UsesIdentityKey); err != nil {
			return nil, "", err
		}
	} else if err := validateClientAuthMethod(authMethod, req.JWKS, req.JWKSURI, s.keyRules()); err != nil {
		return nil, "", err
	}
	// A key-based client is CONFIDENTIAL, whichever path registered it
	// (zeroid#348). client_type was being derived from the separate
	// `confidential` flag, which for a key client is always false — so the admin
	// path typed them "public" while DCR hard-coded "confidential", and the same
	// logical client got a different value depending on how it was created.
	//
	// RFC 6749 §2.1 settles which is right: a confidential client is one
	// "capable of maintaining the confidentiality of their credentials", and a
	// client holding a private key is exactly that. The read paths no longer key
	// off this column directly, so it is no longer load-bearing — but leaving it
	// inconsistent would keep the trap baited for the next reader.
	//
	// No migration accompanies this: a census of dev1 and prod at the time of
	// zeroid#206 found every client registered token_endpoint_auth_method=none,
	// so no key-based row exists to backfill. A workload_token client holds a
	// credential its platform signs, so it is confidential too.
	if authMethod == clientAuthMethodPrivateKeyJWT || authMethod == ClientAuthMethodWorkloadToken {
		clientType = "confidential"
	}
	// A key-based client must NOT also carry a secret. `confidential` and
	// `token_endpoint_auth_method` are independent inputs, and the block above
	// mints a secret off the former before the latter is even read — so
	// {confidential: true, token_endpoint_auth_method: private_key_jwt} would
	// produce a client holding BOTH credentials.
	//
	// That is not cosmetic. The grant paths that route through
	// enforceRegisteredClientAuthMethod would refuse the secret, but
	// client_credentials and ID-JAG redemption verify it directly — so the same
	// client would be refused on one grant and accepted on another, with the
	// weaker credential winning wherever it was accepted. Refuse the
	// contradictory registration rather than silently dropping one half of it,
	// so the operator learns which of the two inputs they did not mean.
	if authMethod == clientAuthMethodPrivateKeyJWT && req.Confidential {
		return nil, "", fmt.Errorf(
			"%w: token_endpoint_auth_method private_key_jwt cannot be combined with confidential=true; "+
				"a key-based client authenticates with its key and is issued no client_secret",
			ErrInvalidClientMetadata)
	}
	// The mirror image, and the one that actually shipped a live fail-open:
	// {confidential: false, token_endpoint_auth_method: client_secret_basic}.
	// `confidential` is what mints the secret, and the method is applied after it
	// and independently — so this combination produced a client REGISTERED to
	// authenticate with a secret it was never issued.
	//
	// Until zeroid#348's predicates landed, such a client authenticated with
	// NOTHING: the old `ClientType != "confidential" && ClientSecret == ""` test
	// was true on both halves and waved it through on authorization_code,
	// refresh_token and CIBA. Measured against the commit before that change, the
	// token endpoint answered 200 with an access token AND a refresh token to a
	// caller holding only a stolen code and a client_id.
	//
	// The predicates closed that by deriving the question from the registered
	// method, which is right — but it leaves such a client unable to authenticate
	// anywhere, because the verifier refuses every secret it could present
	// against an empty stored hash. Refusing the registration turns a 401 the
	// operator debugs later, against a client they believe is correct, into an
	// error at the one moment they can still fix it. Same reasoning and same
	// shape as the refusal above.
	if !req.Confidential && (authMethod == "client_secret_basic" || authMethod == "client_secret_post") {
		return nil, "", fmt.Errorf(
			"%w: token_endpoint_auth_method %s requires confidential=true; without it no client_secret is "+
				"issued and the client could never authenticate",
			ErrInvalidClientMetadata, authMethod)
	}
	if req.UsesIdentityKey {
		if err := validateUsesIdentityKey(req.IdentityID != "", authMethod, req.JWKSURI); err != nil {
			return nil, "", err
		}
	}

	grantTypes := req.GrantTypes
	if len(grantTypes) == 0 {
		// A workload_token client is a service: it can never run
		// authorization_code (MayObtainAuthorizationCode is false).
		if req.Confidential || authMethod == ClientAuthMethodWorkloadToken {
			grantTypes = []string{"client_credentials"}
		} else {
			grantTypes = []string{"authorization_code"}
		}
	}

	redirectURIs := req.RedirectURIs
	if redirectURIs == nil {
		redirectURIs = []string{}
	}
	scopes := req.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	contacts := req.Contacts
	if contacts == nil {
		contacts = []string{}
	}

	var identityID *string
	if req.IdentityID != "" {
		id := req.IdentityID
		identityID = &id
	}

	source := domain.RegistrationSourceInternal
	if req.AllowReservedClientID {
		source = domain.RegistrationSourceSeed
	}

	now := time.Now()
	client := &domain.OAuthClient{
		ID:                           uuid.New().String(),
		ClientID:                     req.ClientID,
		ClientSecret:                 hashedSecret,
		Name:                         req.Name,
		Description:                  req.Description,
		ClientType:                   clientType,
		TokenEndpointAuthMethod:      authMethod,
		GrantTypes:                   grantTypes,
		RedirectURIs:                 redirectURIs,
		Scopes:                       scopes,
		AccessTokenTTL:               req.AccessTokenTTL,
		RefreshTokenTTL:              req.RefreshTokenTTL,
		JWKSURI:                      req.JWKSURI,
		JWKS:                         req.JWKS,
		SoftwareID:                   req.SoftwareID,
		SoftwareVersion:              req.SoftwareVersion,
		Contacts:                     contacts,
		Metadata:                     req.Metadata,
		IdentityID:                   identityID,
		UsesIdentityKey:              req.UsesIdentityKey,
		ClientNotificationEndpoint:   req.ClientNotificationEndpoint,
		BackchannelTokenDeliveryMode: deliveryMode,
		RegistrationSource:           source,
		ChannelTrusted:               TrustedApprovalChannelWrite(ctx),
		IsActive:                     true,
		CreatedAt:                    now,
		UpdatedAt:                    now,
	}

	var createErr error
	if identityID != nil && req.IdentityProjectID != "" {
		createErr = s.repo.CreateLinked(ctx, client, req.IdentityAccountID, req.IdentityProjectID)
	} else {
		createErr = s.repo.Create(ctx, client)
	}
	if err := createErr; err != nil {
		if errors.Is(err, postgres.ErrLinkedIdentityNotInTenant) {
			return nil, "", ErrLinkedIdentityNotInTenant
		}
		if isDuplicateKeyError(err) {
			return nil, "", ErrOAuthClientAlreadyExists
		}
		return nil, "", fmt.Errorf("failed to register oauth client: %w", err)
	}

	log.Info().
		Str("client_id", req.ClientID).
		Str("client_type", clientType).
		Msg("OAuth2 client registered")

	return client, plainSecret, nil
}

// GetPublicClient retrieves a registered public PKCE client by client_id.
func (s *OAuthClientService) GetPublicClient(ctx context.Context, clientID string) (*domain.OAuthClient, error) {
	client, err := s.repo.GetPublicByClientID(ctx, clientID)
	if err != nil {
		return nil, ErrOAuthClientNotFound
	}
	if !client.IsActive {
		return nil, ErrOAuthClientNotFound
	}
	return client, nil
}

// GetClientByClientID retrieves any client (public or confidential) by client_id.
//
// Returns ErrOAuthClientNotFound only when there is genuinely no matching row;
// an operational failure (e.g. DB outage) is returned as-is. Callers that gate
// security decisions on "no row exists" — notably the CIMD registry-first
// fallback — MUST distinguish the two with errors.Is(err, ErrOAuthClientNotFound)
// and fail closed on an operational error, so a transient store failure can't be
// misread as "unregistered" and used to resurrect a deactivated client.
func (s *OAuthClientService) GetClientByClientID(ctx context.Context, clientID string) (*domain.OAuthClient, error) {
	client, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOAuthClientNotFound
		}
		return nil, err
	}

	return client, nil
}

// GetClient retrieves a client by UUID.
func (s *OAuthClientService) GetClient(ctx context.Context, id string) (*domain.OAuthClient, error) {
	return s.clientByID(ctx, id)
}

// clientByID loads a client by UUID. A missing row, or an id that is not a
// UUID and so cannot name one, is ErrOAuthClientNotFound; a store failure is
// returned as it is, so the caller answers it as a server error.
func (s *OAuthClientService) clientByID(ctx context.Context, id string) (*domain.OAuthClient, error) {
	parsed, err := uuid.Parse(id)
	if err != nil {
		return nil, ErrOAuthClientNotFound
	}
	client, err := s.repo.GetByID(ctx, parsed.String())
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrOAuthClientNotFound
	}
	if err != nil {
		return nil, err
	}
	return client, nil
}

// ListClients returns all registered OAuth2 clients.
func (s *OAuthClientService) ListClients(ctx context.Context) ([]*domain.OAuthClient, error) {
	return s.repo.List(ctx)
}

// VerifyClientSecret looks up a client by client_id and verifies the provided
// secret against the stored hash (SHA-256, or legacy bcrypt; see secret_hash.go).
func (s *OAuthClientService) VerifyClientSecret(ctx context.Context, clientID, secret string) (*domain.OAuthClient, error) {
	client, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		return nil, ErrOAuthClientNotFound
	}
	if !client.IsActive {
		return nil, ErrOAuthClientNotFound
	}
	ok, legacy := verifyClientSecret(client.ClientSecret, secret)
	if !ok {
		return nil, ErrInvalidClientSecret
	}
	if shouldUpgradeSecretHash(legacy, !s.bcryptSecrets, secret) {
		// Upgrade a pre-SHA-256 bcrypt hash now that we hold the plaintext, so
		// each existing client pays bcrypt once. Best-effort: the conditional
		// write loses harmlessly to a concurrent rotation, and a failure only
		// means the next verify tries again.
		upgraded, err := s.repo.UpgradeSecretHash(ctx, client.ID, client.ClientSecret, hashClientSecret(secret))
		switch {
		case err != nil:
			log.Warn().Err(err).Str("client_id", clientID).Msg("client secret hash upgrade failed")
		case !upgraded:
			log.Debug().Str("client_id", clientID).Msg("client secret hash upgrade skipped: secret changed concurrently")
		}
	}
	return client, nil
}

// RotateSecret generates and stores a new secret for a client.
// Returns the new plain-text secret (only shown once).
func (s *OAuthClientService) RotateSecret(ctx context.Context, id string) (*domain.OAuthClient, string, error) {
	client, err := s.clientByID(ctx, id)
	if err != nil {
		return nil, "", err
	}
	// A client registered in the trusted approval-channel context gets a new
	// secret only from a caller in that context (approval_channel_write.go).
	if client.ChannelTrusted && !TrustedApprovalChannelWrite(ctx) {
		return nil, "", ErrApprovalChannelWriteNotTrusted
	}
	// Minting a secret for a key-based client would recreate exactly the
	// two-credential state registration refuses: the secret is unusable on the
	// grants that enforce the registered method, and usable on the ones that
	// verify it directly. There is no legitimate reason to rotate a secret a
	// private_key_jwt client should not have.
	if authenticatedByAssertion(client) {
		return nil, "", fmt.Errorf(
			"%w: client is registered for %s and has no client_secret to rotate",
			ErrInvalidClientMetadata, client.TokenEndpointAuthMethod)
	}

	plainSecret, err := generateSecureToken(32)
	if err != nil {
		return nil, "", fmt.Errorf("failed to generate secret: %w", err)
	}
	hashed, err := s.hashNewSecret(plainSecret, bcrypt.DefaultCost)
	if err != nil {
		return nil, "", err
	}
	read := client.UpdatedAt
	client.ClientSecret = hashed
	client.UpdatedAt = time.Now()
	// Conditional on the row being unchanged since it was read: a re-key that
	// landed in between (SetIdentityClientKeys: private_key_jwt, secret
	// deleted) must not be overwritten by this full-row write, which would put
	// the client back on a secret.
	if err := s.writeIfUnmodified(ctx, client, read); err != nil {
		return nil, "", err
	}

	return client, plainSecret, nil
}

// UpdateClient persists changes to a client record.
//
// The repo write underneath is an unrestricted bun UPDATE — it rewrites
// token_endpoint_auth_method, client_secret, jwks, jwks_uri, client_type and
// is_active from whatever struct it is handed. zeroid ships as a library, so
// this is reachable by an embedder holding a *domain.OAuthClient even though no
// HTTP route exposes it. Validating here is what makes "a key-based client
// cannot also carry a secret" true at the ROOT, rather than at two of the three
// callers of that write.
func (s *OAuthClientService) UpdateClient(ctx context.Context, client *domain.OAuthClient) error {
	if err := s.validateClientUpdate(client); err != nil {
		return err
	}
	return s.repo.Update(ctx, client)
}

// validateClientUpdate is UpdateClient's validation and normalisation,
// shared with UpdateClientIfUnmodified.
func (s *OAuthClientService) validateClientUpdate(client *domain.OAuthClient) error {
	if client == nil {
		return fmt.Errorf("%w: client is nil", ErrInvalidClientMetadata)
	}
	if client.TokenEndpointAuthMethod == ClientAuthMethodWorkloadToken {
		// Only a seeded row may carry it (EnsureClient reconciling the
		// operator's config), and it carries no credential of its own.
		if client.RegistrationSource != domain.RegistrationSourceSeed || !s.IsReservedClientID(client.ClientID) {
			return fmt.Errorf("%w: token_endpoint_auth_method %q is only for seeded clients with a reserved id",
				ErrInvalidClientMetadata, client.TokenEndpointAuthMethod)
		}
		if err := validateWorkloadTokenClient(client.ClientSecret != "", client.JWKS, client.JWKSURI, client.UsesIdentityKey); err != nil {
			return err
		}
		client.ClientType = "confidential"
		return nil
	}
	if err := validateClientAuthMethod(client.TokenEndpointAuthMethod, client.JWKS, client.JWKSURI, s.keyRules()); err != nil {
		return err
	}
	if client.TokenEndpointAuthMethod == clientAuthMethodPrivateKeyJWT && client.ClientSecret != "" {
		return fmt.Errorf(
			"%w: a private_key_jwt client cannot also carry a client_secret", ErrInvalidClientMetadata)
	}
	if client.UsesIdentityKey {
		hasIdentity := client.IdentityID != nil && *client.IdentityID != ""
		if err := validateUsesIdentityKey(hasIdentity, client.TokenEndpointAuthMethod, client.JWKSURI); err != nil {
			return err
		}
	}
	// Same convergence RegisterClient applies, for the same reason (RFC 6749
	// §2.1: a key holder maintains the confidentiality of its credentials).
	// Normalising only at registration would let the column drift straight back
	// apart on the very migration an operator is most likely to perform:
	// EnsureClient reconciles token_endpoint_auth_method from config on every
	// start (see server.go), so flipping an existing client to private_key_jwt
	// in zeroid.yaml would rewrite the method and leave client_type="public"
	// behind it. The read paths no longer consult the column, so this is not
	// load-bearing — it is what stops the trap being re-baited.
	if client.TokenEndpointAuthMethod == clientAuthMethodPrivateKeyJWT {
		client.ClientType = "confidential"
	}
	return nil
}

// UpdateClientIfUnmodified is UpdateClient for a read-modify-write that
// rewrites a client's credentials: it validates the same way and writes only
// while the row still carries unmodified as its updated_at (the value the
// caller read). ErrOAuthClientConflict if the row changed, ErrOAuthClientNotFound
// if it is gone.
func (s *OAuthClientService) UpdateClientIfUnmodified(ctx context.Context, client *domain.OAuthClient, unmodified time.Time) error {
	if err := s.validateClientUpdate(client); err != nil {
		return err
	}
	return s.writeIfUnmodified(ctx, client, unmodified)
}

// writeIfUnmodified writes client only while its row still carries unmodified
// as its updated_at. When nothing was written it reads again to tell a row
// that is gone (ErrOAuthClientNotFound) from one changed concurrently
// (ErrOAuthClientConflict); either way the new values were never stored.
func (s *OAuthClientService) writeIfUnmodified(ctx context.Context, client *domain.OAuthClient, unmodified time.Time) error {
	written, err := s.repo.UpdateIfUnmodified(ctx, client, unmodified)
	if err != nil {
		return fmt.Errorf("failed to update oauth client: %w", err)
	}
	if written {
		return nil
	}
	if _, err := s.clientByID(ctx, client.ID); errors.Is(err, ErrOAuthClientNotFound) {
		return ErrOAuthClientNotFound
	}
	return ErrOAuthClientConflict
}

// DeleteClient removes an OAuth2 client. A client registered by a trusted
// approval-channel caller is removed only by one (approval_channel_write.go).
func (s *OAuthClientService) DeleteClient(ctx context.Context, id string) error {
	if !TrustedApprovalChannelWrite(ctx) {
		if client, err := s.repo.GetByID(ctx, id); err == nil && client.ChannelTrusted {
			return ErrApprovalChannelWriteNotTrusted
		}
	}
	return s.repo.Delete(ctx, id)
}

// ListClientsForIdentity returns the clients linked to identityID. The caller
// has already resolved the identity in its tenant; a client carries no tenant
// of its own, so the identity is what scopes this list.
func (s *OAuthClientService) ListClientsForIdentity(ctx context.Context, identityID string) ([]*domain.OAuthClient, error) {
	return s.repo.ListByIdentityID(ctx, identityID)
}

// DeleteClientForIdentity removes the client with UUID id only if it is
// linked to identityID, so it frees the client_id for another identity. A
// client linked to any other identity, or to none, is ErrOAuthClientNotFound.
// A client registered by a trusted approval-channel caller is removed only by
// one, as in DeleteClient. The caller has already resolved the identity in
// its tenant.
func (s *OAuthClientService) DeleteClientForIdentity(ctx context.Context, identityID, id string) error {
	client, err := s.repo.GetByID(ctx, id)
	if err != nil || client.IdentityID == nil || *client.IdentityID != identityID {
		return ErrOAuthClientNotFound
	}
	if client.ChannelTrusted && !TrustedApprovalChannelWrite(ctx) {
		return ErrApprovalChannelWriteNotTrusted
	}
	deleted, err := s.repo.DeleteForIdentity(ctx, id, identityID)
	if err != nil {
		return err
	}
	if !deleted {
		return ErrOAuthClientNotFound
	}
	return nil
}

// ── RFC 7591 / RFC 7592 Dynamic Client Registration ──────────────────────────

// dcrBcryptCost is the work factor used for hashing the registration_access_token.
// Stricter than the default to reflect the higher trust placed in a long-lived
// management bearer that survives a single registration call.
const dcrBcryptCost = 12

// registrableClientAuthMethods are the token_endpoint_auth_method values a
// client may REGISTER with on the admin/internal path.
//
// This is deliberately a superset of nothing and a subset of the RFC 7591
// registry: only methods this server can actually enforce at authentication
// time. Registering a method we cannot check is what produced the zeroid#206
// downgrade — the value was stored, echoed back on read, advertised in the API
// enum, and never consulted, so the operator had every reason to believe their
// key-based client was authenticating.
//
// client_secret_jwt (dropped in OAuth 2.1) and tls_client_auth (RFC 8705,
// deferred pending an mTLS termination story) are absent by design. A client
// needing either must wait for an implementation rather than register a
// promise this server does not keep.
var registrableClientAuthMethods = map[string]bool{
	"none":                        true,
	"client_secret_post":          true,
	"client_secret_basic":         true,
	clientAuthMethodPrivateKeyJWT: true,
}

// validateClientAuthMethod enforces the registration-time contract for
// token_endpoint_auth_method and the key material it implies.
//
// private_key_jwt carries an extra obligation the other methods do not: the
// client must publish a key set, because there is no secret to fall back on.
// Accepting a private_key_jwt registration with neither `jwks` nor `jwks_uri`
// would create a client that cannot ever authenticate — the registration
// equivalent of a write-only credential. Refusing at registration turns that
// into an immediate, actionable error instead of a 401 the operator debugs
// later against a client they believe is correctly configured.
func validateClientAuthMethod(authMethod string, jwks json.RawMessage, jwksURI string, rules keyMaterialRules) error {
	if !registrableClientAuthMethods[authMethod] {
		return fmt.Errorf("%w: token_endpoint_auth_method %q is not supported", ErrInvalidClientMetadata, authMethod)
	}
	if err := validateKeyMaterial(jwks, jwksURI,
		authMethod == clientAuthMethodPrivateKeyJWT,
		rules,
	); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidClientMetadata, err)
	}

	return nil
}

// validateWorkloadTokenClient is the registration contract of a
// workload_token client: it authenticates with its platform's token only, so
// it has no secret, no key set of its own and no identity key. A stray
// credential would be one the method never checks, usable on whichever path
// happened to read it.
func validateWorkloadTokenClient(hasSecret bool, jwks json.RawMessage, jwksURI string, usesIdentityKey bool) error {
	switch {
	case hasSecret:
		return fmt.Errorf("%w: a %s client cannot carry a client_secret", ErrInvalidClientMetadata, ClientAuthMethodWorkloadToken)
	case HasInlineJWKS(jwks) || jwksURI != "":
		return fmt.Errorf("%w: a %s client cannot carry jwks or jwks_uri", ErrInvalidClientMetadata, ClientAuthMethodWorkloadToken)
	case usesIdentityKey:
		return fmt.Errorf("%w: a %s client cannot use its identity's key", ErrInvalidClientMetadata, ClientAuthMethodWorkloadToken)
	}
	return nil
}

// ValidatePrivateKeyJWTSet applies the registration-time checks for an inline
// private_key_jwt key set (validateKeyMaterial) to jwks, so a caller can refuse
// one before doing anything else. Errors wrap ErrInvalidClientMetadata.
func (s *OAuthClientService) ValidatePrivateKeyJWTSet(jwks json.RawMessage) error {
	if err := validateKeyMaterial(jwks, "", true, s.keyRules()); err != nil {
		return fmt.Errorf("%w: %v", ErrInvalidClientMetadata, err)
	}
	return nil
}

// keyMaterialRules parameterises the policy differences between the paths that
// accept client key material. The RULES differ; the CHECKS must not, which is
// why they live in validateKeyMaterial rather than being written out twice. Any
// future hardening — a key-algorithm restriction, a minimum key size, a `kid`
// requirement — then covers every path by construction, instead of by whoever
// adds it remembering there is a second one.
type keyMaterialRules struct {
	// allowPrivateEndpoints permits a plaintext http:// jwks_uri. The registered
	// path offers this hatch for loopback test fixtures because an OPERATOR
	// controls what they register. A self-published CIMD document has no
	// operator, so it never gets the hatch.
	allowPrivateEndpoints bool

	// profile requires the inline set of a client that signs in with it
	// (requireKeys) to hold a key the profile accepts. Others may sit
	// beside it, for servers with another profile.
	profile jwtalg.Profile

	// sameHostAs, when non-empty, requires the jwks_uri host to equal it.
	//
	// Set for CIMD and only for CIMD. Without it an anonymous document can
	// direct this server to fetch from an arbitrary UNRELATED https host with no
	// credential of any kind: verifyClientAssertion resolves the key set BEFORE
	// it checks the signature, so a garbage assertion drives the fetch exactly
	// as well as a real one (measured: 6 outbound requests to a third-party host
	// from 5 unauthenticated calls). Worse, each distinct URL takes a
	// ClientJWKSCache slot that owns a background refresh goroutine, so it also
	// evicts legitimate clients' entries and makes them re-fetch.
	//
	// Same-host is not merely a mitigation, it is the correct posture. CIMD's
	// whole trust anchor is that the document's HOST vouches for the identity;
	// honouring keys served by a different host would trust B to speak for A
	// with nothing establishing that it may. Inline `jwks` is the escape hatch
	// for a publisher who genuinely keeps keys elsewhere, and the 5 KiB document
	// cap fits EC keys comfortably. It also matches how redirect_uris already
	// treat the client_id's own host as the privileged one.
	sameHostAs string
}

// validateKeyMaterial enforces the jwks / jwks_uri contract shared by every path
// that accepts client key material. Pure. Returns a bare error describing the
// problem; callers wrap it with their own sentinel.
func validateKeyMaterial(jwks json.RawMessage, jwksURI string, requireKeys bool, rules keyMaterialRules) error {
	hasInline := HasInlineJWKS(jwks)
	hasURI := jwksURI != ""

	// RFC 7591 §2: "The jwks parameter and the jwks_uri parameter MUST NOT
	// both be present in the same request." Enforced for every method, not
	// just private_key_jwt — an ambiguous key set is a problem whenever it is
	// stored, and a client can change its auth method later.
	if hasInline && hasURI {
		return errors.New("jwks and jwks_uri must not both be present (RFC 7591 §2)")
	}

	if requireKeys && !hasInline && !hasURI {
		return fmt.Errorf("token_endpoint_auth_method %s requires jwks or jwks_uri", clientAuthMethodPrivateKeyJWT)
	}

	// jwks_uri MUST be absolute HTTPS (RFC 7591 §2, OIDC Core §10). This server
	// re-fetches it on every cold cache and every background refresh, and the
	// keys it returns decide who may authenticate as this client — so over
	// cleartext, anyone on the path can substitute the key set and then mint
	// valid assertions for the client at will. The sibling
	// client_notification_endpoint check has required HTTPS for the same reason
	// since CIBA landed.
	if hasURI {
		u, err := url.Parse(jwksURI)
		if err != nil {
			return fmt.Errorf("jwks_uri is not a valid URL: %v", err)
		}
		if u.Host == "" || (u.Scheme != "https" && (!rules.allowPrivateEndpoints || u.Scheme != "http")) {
			return fmt.Errorf("jwks_uri must be an absolute https:// URL (got %q)", jwksURI)
		}
		// Hostname(), not Host: the comparison is about WHO controls the name,
		// and a port does not change that. Comparing Host would also reject the
		// same origin spelled with its default port — https://app.example.com
		// versus https://app.example.com:443 — which a document generator may
		// well emit. Hostname() is also what domainAllowed already compares, so
		// the two host checks in this feature agree on what "same host" means.
		if rules.sameHostAs != "" && !strings.EqualFold(u.Hostname(), rules.sameHostAs) {
			return fmt.Errorf(
				"jwks_uri host %q must equal the client_id host %q — a self-published document may only "+
					"publish keys on its own host; use an inline jwks to serve them from elsewhere",
				u.Hostname(), rules.sameHostAs)
		}
	}

	// Reject an inline JWKS that is not a parseable key set NOW rather than at
	// first authentication. The parse is cheap and the failure is the client
	// developer's to fix.
	//
	// The key-material check runs FIRST, on the raw members: a set carrying a
	// private exponent or a symmetric secret must never be stored, and whether
	// the parser keeps or drops such a member is not something to depend on.
	// The stored value is the raw document, not a re-encoding of the parse.
	if hasInline {
		if err := validatePublicSigningJWKS(jwks); err != nil {
			return err
		}
		set, err := jwk.Parse(jwks)
		if err != nil {
			return fmt.Errorf("jwks is not a valid JWK Set: %v", err)
		}
		if set.Len() == 0 {
			return errors.New("jwks contains no keys")
		}
		usable, err := profileKeys(rules.profile, set)
		if err != nil {
			return err
		}
		// A set the client does not sign in with, such as one kept beside a
		// secret, is checked if the client ever moves to private_key_jwt.
		if requireKeys && usable.Len() == 0 {
			return fmt.Errorf("jwks: %w", keyNotInProfile(rules.profile))
		}
	}

	return nil
}

// dcrAllowedAuthMethods are the only token_endpoint_auth_method values
// dynamically-registered clients may declare. Enforced at the service layer
// as defense-in-depth so a direct call to DynamicRegisterClient or
// UpdateDynamicClient (bypassing the handler) cannot smuggle in "none" or
// an unsupported value.
var dcrAllowedAuthMethods = map[string]bool{
	"client_secret_post":          true,
	"client_secret_basic":         true,
	clientAuthMethodPrivateKeyJWT: true,
}

// dcrAllowedGrantTypes mirrors the handler-layer allow-list. Service-layer
// enforcement guards against direct service-method callers.
var dcrAllowedGrantTypes = map[string]bool{
	"client_credentials":                          true,
	"urn:ietf:params:oauth:grant-type:jwt-bearer": true,
}

// validateDCRSubmittedFields runs the service-layer defense for grant_types
// and token_endpoint_auth_method. Returns the normalised auth method (with
// the default applied for empty input) or an error.
func validateDCRSubmittedFields(grantTypes []string, authMethod string, jwks json.RawMessage, jwksURI string, rules keyMaterialRules) (string, error) {
	for _, gt := range grantTypes {
		if !dcrAllowedGrantTypes[gt] {
			return "", fmt.Errorf("grant_type %q is not permitted for dynamically-registered clients", gt)
		}
	}
	if authMethod == "" {
		// RFC 7591 §2 default. Older drafts and some examples used
		// client_secret_post; we conform to the published spec for
		// interoperability with standards-compliant clients that omit
		// the field expecting the spec default.
		//
		// Applied and then validated like any other value — NOT returned
		// early. The submitted jwks/jwks_uri are stored whatever the method,
		// so returning here stored an unchecked key set, private key
		// material included, for every request that omitted the field.
		authMethod = "client_secret_basic"
	}
	if !dcrAllowedAuthMethods[authMethod] {
		return "", fmt.Errorf("token_endpoint_auth_method %q is not permitted for dynamically-registered clients", authMethod)
	}
	// private_key_jwt brings key material with it; the same registration-time
	// contract applies here as on the admin path (exactly one of jwks/jwks_uri,
	// present, parseable). Shared with RegisterClient so the two registration
	// surfaces cannot drift.
	if err := validateClientAuthMethod(authMethod, jwks, jwksURI, rules); err != nil {
		return "", err
	}
	return authMethod, nil
}

// DynamicRegisterClientRequest is the input shape for RFC 7591 dynamic registration.
// Mirrors RegisterClientRequest's confidential-client subset — DCR-issued clients
// are always confidential (they get a client_secret and an opaque registration token).
type DynamicRegisterClientRequest struct {
	Name                    string
	GrantTypes              []string
	Scopes                  []string
	RedirectURIs            []string
	TokenEndpointAuthMethod string
	// JWKS / JWKSURI carry the client's public key set for
	// token_endpoint_auth_method=private_key_jwt. Exactly one may be set
	// (RFC 7591 §2); both empty is valid only for the secret-based methods.
	JWKS            json.RawMessage
	JWKSURI         string
	SoftwareID      string
	SoftwareVersion string
	Contacts        []string
	Metadata        json.RawMessage
}

// DynamicRegisterClient creates an OAuth2 client via RFC 7591 dynamic registration.
// Returns the created client, the plain-text client_secret, and the plain-text
// registration_access_token. Both are shown once and never stored in plain form;
// callers MUST return them to the registrant on the registration response and
// then drop the values from memory.
func (s *OAuthClientService) DynamicRegisterClient(ctx context.Context, req DynamicRegisterClientRequest) (*domain.OAuthClient, string, string, error) {
	if req.Name == "" {
		return nil, "", "", fmt.Errorf("name is required")
	}

	// The id is random, so it is reserved only if the deployment reserved a
	// prefix it happens to start with (a short hex one, say). Draw again
	// rather than refuse a registrant who chose nothing; refuse only if every
	// draw lands in the reservation.
	var clientID string
	for range 8 {
		id, err := generateSecureToken(16)
		if err != nil {
			return nil, "", "", fmt.Errorf("failed to generate client_id: %w", err)
		}
		if !s.IsReservedClientID(id) {
			clientID = id
			break
		}
	}
	if clientID == "" {
		return nil, "", "", ErrReservedClientID
	}

	plainRegToken, err := generateSecureToken(32)
	if err != nil {
		return nil, "", "", fmt.Errorf("failed to generate registration_access_token: %w", err)
	}
	hashedRegToken, err := s.hashNewSecret(plainRegToken, dcrBcryptCost)
	if err != nil {
		return nil, "", "", fmt.Errorf("failed to hash registration token: %w", err)
	}

	grantTypes := req.GrantTypes
	if len(grantTypes) == 0 {
		grantTypes = []string{"client_credentials"}
	}
	authMethod, err := validateDCRSubmittedFields(grantTypes, req.TokenEndpointAuthMethod, req.JWKS, req.JWKSURI, s.keyRules())
	if err != nil {
		return nil, "", "", err
	}

	// A private_key_jwt client gets NO client_secret. Issuing one anyway would
	// hand the registrant a second, weaker credential for the same client — and
	// since enforceRegisteredClientAuthMethod refuses secret-based auth for such
	// a client, it would be a secret that cannot be used but can still leak.
	// The registration response omits client_secret entirely in that case.
	var plainSecret, hashedSecret string
	if authMethod != clientAuthMethodPrivateKeyJWT {
		plainSecret, err = generateSecureToken(32)
		if err != nil {
			return nil, "", "", fmt.Errorf("failed to generate client_secret: %w", err)
		}
		hashedSecret, err = s.hashNewSecret(plainSecret, dcrBcryptCost)
		if err != nil {
			return nil, "", "", err
		}
	}

	scopes := req.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	redirectURIs := req.RedirectURIs
	if redirectURIs == nil {
		redirectURIs = []string{}
	}
	contacts := req.Contacts
	if contacts == nil {
		contacts = []string{}
	}

	now := time.Now()
	client := &domain.OAuthClient{
		ID:           uuid.New().String(),
		ClientID:     clientID,
		ClientSecret: hashedSecret,
		Name:         req.Name,
		// Confidential in the sense that matters: the client authenticates.
		// A private_key_jwt client holds a key rather than a secret, but it is
		// emphatically not a public client, and typing it "public" would put it
		// on verifyConfidentialClientAuth's no-credential pass-through.
		ClientType:              "confidential",
		TokenEndpointAuthMethod: authMethod,
		GrantTypes:              grantTypes,
		RedirectURIs:            redirectURIs,
		Scopes:                  scopes,
		JWKS:                    req.JWKS,
		JWKSURI:                 req.JWKSURI,
		SoftwareID:              req.SoftwareID,
		SoftwareVersion:         req.SoftwareVersion,
		Contacts:                contacts,
		Metadata:                req.Metadata,
		// backchannel_token_delivery_mode has a NOT NULL DEFAULT 'poll' + a CHECK
		// constraint (migration 021). Bun inserts the Go zero value rather than
		// letting the DB default fire, so DCR clients must set this explicitly or
		// the INSERT fails the CHECK with SQLSTATE 23514 (a 500 at the handler).
		// DCR clients don't use CIBA, so 'poll' is the safe baseline.
		BackchannelTokenDeliveryMode: string(domain.BackchannelNotificationPoll),
		RegistrationSource:           "dynamic",
		RegistrationAccessToken:      string(hashedRegToken),
		IsActive:                     true,
		CreatedAt:                    now,
		UpdatedAt:                    now,
	}

	if err := s.repo.Create(ctx, client); err != nil {
		if isDuplicateKeyError(err) {
			return nil, "", "", ErrOAuthClientAlreadyExists
		}
		return nil, "", "", fmt.Errorf("failed to register oauth client: %w", err)
	}

	log.Info().
		Str("client_id", clientID).
		Msg("OAuth2 client registered via RFC 7591 dynamic registration")

	return client, plainSecret, plainRegToken, nil
}

// VerifyRegistrationToken looks up a dynamically registered client by client_id
// and verifies the provided registration_access_token against the stored hash, SHA-256
// or the bcrypt of earlier versions.
// Used to authenticate RFC 7592 management requests (GET/PUT/DELETE /oauth2/register/{client_id}).
//
// Response time does not tell a client_id that does not exist from a wrong token,
// except for a client whose token is stored in the format the server no longer
// writes: bcrypt by default, SHA-256 once bcryptSecrets is turned on. Its id is
// random and is not a secret.
//
// Errors are distinguished:
//   - ErrOAuthClientNotFound: row absent or row is not a dynamic client or hash mismatch.
//     Callers map this to 401 invalid_token.
//   - any other error: a DB or infrastructure failure. Callers must map this to 5xx,
//     not 401, so an outage is not masquerading as an auth failure.
func (s *OAuthClientService) VerifyRegistrationToken(ctx context.Context, clientID, regToken string) (*domain.OAuthClient, error) {
	client, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		// sql.ErrNoRows is the genuine not-found; equalise timing and return 401.
		// Anything else is a DB/infra failure that the handler must propagate as 500.
		if errors.Is(err, sql.ErrNoRows) {
			verifyClientSecret(s.absentTokenHash, regToken)
			return nil, ErrOAuthClientNotFound
		}
		return nil, fmt.Errorf("verify registration token: %w", err)
	}
	if client.RegistrationSource != "dynamic" {
		verifyClientSecret(s.absentTokenHash, regToken)
		return nil, ErrOAuthClientNotFound
	}
	if ok, _ := verifyClientSecret(client.RegistrationAccessToken, regToken); !ok {
		return nil, ErrOAuthClientNotFound
	}
	return client, nil
}

// UpdateDynamicClient replaces the mutable metadata of a dynamically registered client
// per RFC 7592 §3 (full replacement, not partial update).
// The client_id and secrets are immutable after registration.
func (s *OAuthClientService) UpdateDynamicClient(ctx context.Context, clientID string, req DynamicRegisterClientRequest) (*domain.OAuthClient, error) {
	client, err := s.repo.GetByClientID(ctx, clientID)
	if err != nil {
		// Distinguish genuine not-found from infra failure so the handler
		// can return 401 vs 5xx appropriately. Same pattern as
		// VerifyRegistrationToken — a DB outage must not look like "no
		// such client".
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOAuthClientNotFound
		}
		return nil, fmt.Errorf("update dynamic client: lookup failed: %w", err)
	}
	if client.RegistrationSource != "dynamic" {
		return nil, ErrOAuthClientNotFound
	}
	// RFC 7592 §3: PUT is a full replacement. The handler applies RFC 7591 defaults
	// for any omitted fields before calling here, so all fields are unconditionally replaced.
	grantTypes := req.GrantTypes
	if grantTypes == nil {
		grantTypes = []string{"client_credentials"}
	}
	authMethod, err := validateDCRSubmittedFields(grantTypes, req.TokenEndpointAuthMethod, req.JWKS, req.JWKSURI, s.keyRules())
	if err != nil {
		return nil, err
	}
	scopes := req.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	redirectURIs := req.RedirectURIs
	if redirectURIs == nil {
		redirectURIs = []string{}
	}
	contacts := req.Contacts
	if contacts == nil {
		contacts = []string{}
	}

	client.Name = req.Name
	client.GrantTypes = grantTypes
	client.Scopes = scopes
	client.RedirectURIs = redirectURIs
	client.TokenEndpointAuthMethod = authMethod
	// RFC 7592 §3 full replacement: key material is replaced along with
	// everything else. Omitting these would let a client switch to
	// private_key_jwt while keeping a stale key set, or rotate its auth method
	// away from private_key_jwt while the old keys stayed live.
	client.JWKS = req.JWKS
	client.JWKSURI = req.JWKSURI
	// Switching an existing DCR client to private_key_jwt must REVOKE the
	// secret it was issued at registration. Leaving it set is the migration an
	// operator reaching for key-based auth would actually perform — very often
	// because that secret leaked — and it would leave the leaked credential
	// live and accepted on client_credentials and ID-JAG forever, with no API
	// to remove it.
	if authMethod == clientAuthMethodPrivateKeyJWT {
		client.ClientSecret = ""
	}
	client.SoftwareID = req.SoftwareID
	client.SoftwareVersion = req.SoftwareVersion
	client.Contacts = contacts
	client.Metadata = req.Metadata
	client.UpdatedAt = time.Now()
	if err := s.repo.Update(ctx, client); err != nil {
		// Deleted since it was read: the handler answers as it does for a
		// client that no longer exists, not with a server error.
		if errors.Is(err, sql.ErrNoRows) {
			return nil, ErrOAuthClientNotFound
		}
		return nil, fmt.Errorf("failed to update dynamic client: %w", err)
	}
	return client, nil
}

// DeleteDynamicClient removes a dynamically registered client by its client_id.
// The registration_source = 'dynamic' guard is enforced at the repo layer too,
// so this method cannot accidentally remove an internal client.
func (s *OAuthClientService) DeleteDynamicClient(ctx context.Context, clientID string) error {
	return s.repo.DeleteByClientID(ctx, clientID)
}

// generateSecureToken creates a cryptographically random hex-encoded token.
func generateSecureToken(byteLen int) (string, error) {
	b := make([]byte, byteLen)
	if _, err := rand.Read(b); err != nil {
		return "", fmt.Errorf("failed to generate secure token: %w", err)
	}
	return hex.EncodeToString(b), nil
}

// ErrPrivateNotificationEndpoint is the sentinel returned when an outbound
// destination resolves to a private / loopback / link-local / multicast /
// CGN / unspecified address. Service-layer validation errors wrap this via
// %w so callers (registration handler, request-time dispatch checks) can use
// errors.Is to recognise the SSRF-guard rejection consistently. The error
// deliberately does NOT echo the resolved IP back to the caller — leaking
// our internal DNS view of the client's hostname is not a useful diagnostic
// for the client and could expose split-horizon DNS topology.
//
// Mitigation for GHSA-599q-j34m-33vc — unguarded outbound HTTPS from CIBA
// notification dispatch could be used as an SSRF primitive to scan internal
// networks or hit cloud-metadata services from inside the zeroid process.
var ErrPrivateNotificationEndpoint = errors.New("client_notification_endpoint resolves to a private or reserved address")

// dnsLookupTimeout caps each resolve call so a slow / hanging DNS server
// cannot stall a registration or dispatch indefinitely. 2 seconds is well
// above typical resolver latency and leaves headroom inside the surrounding
// HTTP request budget.
const dnsLookupTimeout = 2 * time.Second

// validateNotificationEndpoint enforces the CIBA Core §4 rule that
// client_notification_endpoint MUST be an absolute HTTPS URL. http:// is
// rejected so the server can never POST the per-request bearer
// (client_notification_token) over plaintext.
//
// When allowPrivate is false (production default), the host is resolved with
// a 2-second timeout and every returned IP is checked against a
// private/reserved-range blocklist. If ANY resolved IP is blocked, the
// registration is rejected — DNS-rebinding defence (a hostname pointing at
// both public and private IPs is treated as hostile). Pass allowPrivate=true
// ONLY in test/dev contexts where you register endpoints like
// https://localhost:8080/; in that mode DNS resolution is skipped entirely
// so synthetic RFC 6761 .test/.example/.invalid fixtures don't hard-fail.
func validateNotificationEndpoint(ctx context.Context, raw string, allowPrivate bool) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid client_notification_endpoint: %w", err)
	}
	if u.Scheme != "https" {
		return fmt.Errorf("client_notification_endpoint must be https, got %q", u.Scheme)
	}
	if u.Host == "" {
		return fmt.Errorf("client_notification_endpoint must include a host")
	}
	return resolveAndCheckHost(ctx, u.Hostname(), allowPrivate)
}

// resolveAndCheckHost performs a timeout-bounded DNS lookup for host and
// rejects if ANY returned IP is in the private/reserved blocklist (DNS-
// rebinding defence: a hostname that mixes public and private A records is
// treated as hostile). When allowPrivate is true, DNS resolution is skipped
// entirely — synthetic RFC 6761 .test/.example/.invalid fixtures in
// integration tests would otherwise hard-fail under NXDOMAIN.
//
// The resolved IP is logged at debug level for operator triage but NOT
// echoed back to the caller — leaking our internal DNS view of the client's
// hostname is not a useful diagnostic for the client and could expose
// split-horizon DNS topology.
//
// Pure-IP hostnames are also handled — the resolver returns a single-entry
// slice with the literal IP, so the blocklist check applies to direct
// IP-as-host registrations like https://10.0.0.5/.
func resolveAndCheckHost(ctx context.Context, host string, allowPrivate bool) error {
	if allowPrivate {
		return nil
	}
	lookupCtx, cancel := context.WithTimeout(ctx, dnsLookupTimeout)
	defer cancel()
	ips, err := lookupIPs(lookupCtx, host)
	if err != nil {
		return fmt.Errorf("client_notification_endpoint host %q does not resolve: %w", host, err)
	}
	if len(ips) == 0 {
		return fmt.Errorf("client_notification_endpoint host %q returned no IPs", host)
	}
	for _, ip := range ips {
		if isBlockedIP(ip) {
			log.Debug().
				Str("host", host).
				Str("blocked_ip", ip.String()).
				Msg("SSRF guard rejected notification endpoint")
			return ErrPrivateNotificationEndpoint
		}
	}
	return nil
}

// lookupIPs is a package-level var so tests can inject a stubbed resolver
// without touching real DNS. Production uses net.DefaultResolver.LookupIPAddr
// which honours the supplied context (so the dnsLookupTimeout actually
// bounds the call — net.LookupIP does not respect context).
var lookupIPs = func(ctx context.Context, host string) ([]net.IP, error) {
	addrs, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return nil, err
	}
	ips := make([]net.IP, len(addrs))
	for i, a := range addrs {
		ips[i] = a.IP
	}
	return ips, nil
}

// isBlockedIP returns true for any IP that should not be reachable as a
// CIBA notification target. Covers, in order:
//
// Via stdlib helpers:
//   - RFC 1918 IPv4 private (10/8, 172.16/12, 192.168/16) — net.IP.IsPrivate
//   - RFC 4193 IPv6 ULA (fc00::/7) — net.IP.IsPrivate, also catches Azure
//     IMDS at fd00:ec2::254 which sits inside fc00::/7
//   - Loopback (127/8, ::1) — net.IP.IsLoopback
//   - Link-local unicast (169.254/16, fe80::/10) — net.IP.IsLinkLocalUnicast.
//     Catches AWS/GCP IMDS at 169.254.169.254.
//   - Multicast (224/4, ff00::/8) — net.IP.IsMulticast. Strict superset of
//     IsLinkLocalMulticast (224.0.0/24, ff02::/16), so the link-local check
//     is implied and not repeated.
//   - Unspecified (0.0.0.0, ::) — net.IP.IsUnspecified
//
// Manual ranges not exposed by stdlib:
//   - RFC 1122 "this network" (0.0.0.0/8) — IsUnspecified only catches the
//     single address 0.0.0.0; the rest of the /8 should also never appear
//     as a destination.
//   - RFC 6598 Carrier-Grade NAT (100.64.0.0/10)
//   - RFC 5737 documentation (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) —
//     not publicly routed; could be hijacked locally.
//   - RFC 2544 benchmarking (198.18.0.0/15) — for network-device testing,
//     never publicly routed.
//   - RFC 1112 / RFC 6890 reserved (240.0.0.0/4) — class E reserved, never
//     allocated for routing.
func isBlockedIP(ip net.IP) bool {
	if ip.IsPrivate() ||
		ip.IsLoopback() ||
		ip.IsLinkLocalUnicast() ||
		ip.IsMulticast() ||
		ip.IsUnspecified() {
		return true
	}
	v4 := ip.To4()
	if v4 == nil {
		return false
	}
	switch {
	case v4[0] == 0:
		// RFC 1122 "this network": 0.0.0.0/8
		return true
	case v4[0] == 100 && v4[1]&0xC0 == 0x40:
		// RFC 6598 CGN: 100.64.0.0/10
		return true
	case v4[0] == 192 && v4[1] == 0 && v4[2] == 2:
		// RFC 5737 TEST-NET-1: 192.0.2.0/24
		return true
	case v4[0] == 198 && v4[1] == 51 && v4[2] == 100:
		// RFC 5737 TEST-NET-2: 198.51.100.0/24
		return true
	case v4[0] == 203 && v4[1] == 0 && v4[2] == 113:
		// RFC 5737 TEST-NET-3: 203.0.113.0/24
		return true
	case v4[0] == 198 && v4[1]&0xFE == 18:
		// RFC 2544 benchmarking: 198.18.0.0/15
		return true
	case v4[0]&0xF0 == 0xF0:
		// RFC 1112 / RFC 6890 reserved: 240.0.0.0/4. Excludes 255.255.255.255
		// only in the broadcast sense — that's caught by IsLinkLocalUnicast/
		// IsLoopback for typical interfaces, and would be hostile as a
		// destination either way.
		return true
	}
	return false
}
