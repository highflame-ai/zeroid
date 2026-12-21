package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
)

// OAuthClientRepository handles database operations for OAuth2 clients.
type OAuthClientRepository struct {
	db *bun.DB
}

// NewOAuthClientRepository creates a new OAuthClientRepository.
func NewOAuthClientRepository(db *bun.DB) *OAuthClientRepository {
	return &OAuthClientRepository{db: db}
}

// ErrLinkedIdentityNotInTenant: the identity an OAuth client links to is no
// longer in the account and project its link was checked in (it moved, or
// is gone).
var ErrLinkedIdentityNotInTenant = errors.New("the linked identity is not in this account and project")

// CreateLinked inserts client, which links to identity client.IdentityID,
// in one transaction with a FOR SHARE lock on that identity scoped to
// (accountID, projectID). A concurrent move of the identity to another
// project (which locks it FOR UPDATE) either commits first, and the identity
// is no longer found here (ErrLinkedIdentityNotInTenant, nothing inserted),
// or waits for this insert, and the move then refuses an identity that holds
// a credential. client_credentials resolves a linked identity by id alone,
// so the link must never outlive a move.
func (r *OAuthClientRepository) CreateLinked(ctx context.Context, client *domain.OAuthClient, accountID, projectID string) error {
	if client.IdentityID == nil || *client.IdentityID == "" {
		return errors.New("failed to create oauth client: no linked identity")
	}
	insert := func(ctx context.Context) error {
		var id string
		err := dbOrTx(ctx, r.db).NewSelect().TableExpr("identities").Column("id").
			Where("id = ?", *client.IdentityID).
			Where("account_id = ?", accountID).
			Where("project_id = ?", projectID).
			For("SHARE").
			Scan(ctx, &id)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrLinkedIdentityNotInTenant
		}
		if err != nil {
			return fmt.Errorf("failed to lock the linked identity: %w", err)
		}
		return r.Create(ctx, client)
	}
	if hasTx(ctx) {
		return insert(ctx)
	}
	return r.db.RunInTx(ctx, nil, func(ctx context.Context, tx bun.Tx) error {
		return insert(WithTx(ctx, tx))
	})
}

// Create inserts a new OAuth2 client.
func (r *OAuthClientRepository) Create(ctx context.Context, client *domain.OAuthClient) error {
	_, err := dbOrTx(ctx, r.db).NewInsert().Model(client).Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to create oauth client: %w", err)
	}
	return nil
}

// GetByClientID retrieves a client by its globally unique OAuth2 client_id.
func (r *OAuthClientRepository) GetByClientID(ctx context.Context, clientID string) (*domain.OAuthClient, error) {
	client := &domain.OAuthClient{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(client).
		Where("client_id = ?", clientID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get oauth client: %w", err)
	}
	return client, nil
}

// GetPublicByClientID retrieves a public client by its OAuth2 client_id only.
// Public PKCE clients are identified by client_type = 'public'.
func (r *OAuthClientRepository) GetPublicByClientID(ctx context.Context, clientID string) (*domain.OAuthClient, error) {
	client := &domain.OAuthClient{}
	err := r.db.NewSelect().Model(client).
		Where("client_id = ?", clientID).
		Where("client_type = ?", "public").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get public oauth client: %w", err)
	}
	return client, nil
}

// GetByID retrieves a client by its UUID.
func (r *OAuthClientRepository) GetByID(ctx context.Context, id string) (*domain.OAuthClient, error) {
	client := &domain.OAuthClient{}
	err := r.db.NewSelect().Model(client).
		Where("id = ?", id).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get oauth client: %w", err)
	}
	return client, nil
}

// List returns all registered OAuth2 clients.
func (r *OAuthClientRepository) List(ctx context.Context) ([]*domain.OAuthClient, error) {
	var clients []*domain.OAuthClient
	err := r.db.NewSelect().Model(&clients).
		OrderExpr("created_at DESC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list oauth clients: %w", err)
	}
	return clients, nil
}

// ListByIdentityID returns the clients linked to one identity, newest first.
func (r *OAuthClientRepository) ListByIdentityID(ctx context.Context, identityID string) ([]*domain.OAuthClient, error) {
	var clients []*domain.OAuthClient
	err := r.db.NewSelect().Model(&clients).
		Where("identity_id = ?", identityID).
		OrderExpr("created_at DESC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list oauth clients for identity: %w", err)
	}
	return clients, nil
}

// DeleteForIdentity removes a client only while it is still linked to
// identityID, in one statement, so a link that changes between a caller's
// read and this delete cannot remove another identity's client. It reports
// whether a row was deleted.
func (r *OAuthClientRepository) DeleteForIdentity(ctx context.Context, id, identityID string) (bool, error) {
	res, err := r.db.NewDelete().
		TableExpr("oauth_clients").
		Where("id = ?", id).
		Where("identity_id = ?", identityID).
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to delete oauth client: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Update persists changes to an OAuth2 client.
func (r *OAuthClientRepository) Update(ctx context.Context, client *domain.OAuthClient) error {
	res, err := r.db.NewUpdate().Model(client).Where("id = ?", client.ID).Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to update oauth client: %w", err)
	}
	// A row deleted since the caller read it (and perhaps re-registered under
	// the same client_id with a new id) is not updated; say so rather than
	// report success for a write that did not happen.
	if n, err := res.RowsAffected(); err == nil && n == 0 {
		return fmt.Errorf("failed to update oauth client: %w", sql.ErrNoRows)
	}
	return nil
}

// UpdateIfUnmodified persists changes to an OAuth2 client only while its row
// still carries the updated_at the caller read (unmodified), and reports
// whether it wrote. It is the optimistic lock of a read-modify-write that
// rewrites a client's credentials (a re-key, a secret rotation): two of those
// racing on full rows would otherwise let the later write resurrect what the
// earlier one replaced, such as a secret a re-key had just deleted.
func (r *OAuthClientRepository) UpdateIfUnmodified(ctx context.Context, client *domain.OAuthClient, unmodified time.Time) (bool, error) {
	res, err := r.db.NewUpdate().Model(client).
		Where("id = ?", client.ID).
		Where("updated_at = ?", unmodified).
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to update oauth client: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// bindingClientShapeSQL holds for an OAuth client that is exactly what a
// credential binding creates for the identity it is linked to: private_key_jwt,
// registered through the admin path ('internal'), named 'IdP client for <...>',
// allowed exactly the token-exchange and jwt-bearer grants, no jwks_uri, and an
// inline set of one EC P-256 key whose kid is that identity's id. Migration 088
// marks existing clients by the same test. jsonb -> and ->> yield NULL on a
// type mismatch, so no jwks value makes it raise an error.
const bindingClientShapeSQL = `token_endpoint_auth_method = 'private_key_jwt'
	AND registration_source = 'internal'
	AND COALESCE(jwks_uri, '') = ''
	AND name LIKE 'IdP client for %'
	AND grant_types @> ARRAY['urn:ietf:params:oauth:grant-type:token-exchange',
	                         'urn:ietf:params:oauth:grant-type:jwt-bearer']::text[]
	AND grant_types <@ ARRAY['urn:ietf:params:oauth:grant-type:token-exchange',
	                         'urn:ietf:params:oauth:grant-type:jwt-bearer']::text[]
	AND jwks -> 'keys' -> 1 IS NULL
	AND jwks -> 'keys' -> 0 ->> 'kid' = identity_id::text
	AND jwks -> 'keys' -> 0 ->> 'kty' = 'EC'
	AND jwks -> 'keys' -> 0 ->> 'crv' = 'P-256'`

// SyncIdentityKeyCopies writes jwks, the JWK Set of identityID's current
// public key, to every client linked to identityID that authenticates with
// that key (uses_identity_key). It also marks, and writes the key to, every
// unmarked client linked to identityID that is exactly what a credential
// binding creates (bindingClientShapeSQL): one a binary that predates the mark
// created, after migration 088 ran. A client registered with keys of its own is
// not touched. Run it in the transaction that changes the identity's key, so no
// client row outlives the change holding the old key. It reports how many
// clients it wrote.
func (r *OAuthClientRepository) SyncIdentityKeyCopies(ctx context.Context, identityID string, jwks json.RawMessage) (int64, error) {
	res, err := dbOrTx(ctx, r.db).NewUpdate().
		TableExpr("oauth_clients").
		Set("jwks = ?::jsonb", string(jwks)).
		Set("uses_identity_key = true").
		Set("updated_at = now()").
		Where("identity_id = ?", identityID).
		Where("(uses_identity_key OR ("+bindingClientShapeSQL+"))").
		// A copy that is already this key is left alone, updated_at included.
		Where("(NOT uses_identity_key OR jwks IS DISTINCT FROM ?::jsonb)", string(jwks)).
		Exec(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to sync the identity's key to its oauth clients: %w", err)
	}
	return res.RowsAffected()
}

// UpgradeSecretHash swaps a client's stored secret hash from oldHash to
// newHash and reports whether it did. Conditional on oldHash so it never
// overwrites a concurrent rotation, and column-scoped so it can't clobber
// other fields. updated_at is left alone on purpose: the secret is unchanged,
// only its storage format moves.
func (r *OAuthClientRepository) UpgradeSecretHash(ctx context.Context, id, oldHash, newHash string) (bool, error) {
	res, err := r.db.NewUpdate().
		TableExpr("oauth_clients").
		Set("client_secret = ?", newHash).
		Where("id = ?", id).
		Where("client_secret = ?", oldHash).
		Exec(ctx)
	if err != nil {
		return false, fmt.Errorf("failed to upgrade oauth client secret hash: %w", err)
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

// Delete removes an OAuth2 client (hard delete — clients are admin-controlled).
func (r *OAuthClientRepository) Delete(ctx context.Context, id string) error {
	_, err := r.db.NewDelete().
		TableExpr("oauth_clients").
		Where("id = ?", id).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete oauth client: %w", err)
	}
	return nil
}

// DeleteByClientID removes a dynamically registered client by its OAuth2 client_id.
// Used by RFC 7592 DELETE /oauth2/register/{client_id} where auth is the
// registration_access_token, not an admin UUID.
// The registration_source = 'dynamic' guard is defense-in-depth — the service layer
// also checks this before calling, but the repo must never delete internal clients
// regardless of how it is called.
func (r *OAuthClientRepository) DeleteByClientID(ctx context.Context, clientID string) error {
	_, err := r.db.NewDelete().
		TableExpr("oauth_clients").
		Where("client_id = ?", clientID).
		Where("registration_source = 'dynamic'").
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete oauth client: %w", err)
	}
	return nil
}
