package postgres

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/uuid"
	"github.com/uptrace/bun"
	"github.com/uptrace/bun/dialect/pgdialect"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/middleware"
)

// IdentityRepository handles database operations for identities.
type IdentityRepository struct {
	db *bun.DB
}

// NewIdentityRepository creates a new IdentityRepository.
func NewIdentityRepository(db *bun.DB) *IdentityRepository {
	return &IdentityRepository{db: db}
}

// Create inserts a new identity.
func (r *IdentityRepository) Create(ctx context.Context, identity *domain.Identity) error {
	db := dbOrTx(ctx, r.db)
	_, err := db.NewInsert().Model(identity).Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to create identity: %w", err)
	}
	return nil
}

// GetByID retrieves an identity by its UUID, scoped to account + project.
func (r *IdentityRepository) GetByID(ctx context.Context, id, accountID, projectID string) (*domain.Identity, error) {
	identity := &domain.Identity{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(identity).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}
	return identity, nil
}

// GetByIDInAccounts retrieves an identity by its UUID, provided it belongs to
// one of accountIDs. The project is not constrained: it is read FROM the row.
//
// It exists for one caller shape, where the id is a server-held reference and
// the tenant is what the lookup is meant to discover: an OAuth client's
// identity_id link, resolved against an external issuer's allowed_accounts on
// the ID-JAG grant. The account constraint is applied in SQL, so a link into a
// tenant the issuer does not admit is indistinguishable from no row at all and
// nothing outside the admitted set is ever loaded. Never pass a caller-supplied
// id here; caller input belongs on GetByID, which pins the project too.
//
// An empty accountIDs matches nothing. It short-circuits to sql.ErrNoRows
// rather than emitting `IN ()`.
func (r *IdentityRepository) GetByIDInAccounts(ctx context.Context, id string, accountIDs []string) (*domain.Identity, error) {
	if len(accountIDs) == 0 {
		return nil, fmt.Errorf("failed to get identity: %w", sql.ErrNoRows)
	}
	identity := &domain.Identity{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(identity).
		Where("id = ?", id).
		Where("account_id IN (?)", bun.List(accountIDs)).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}
	return identity, nil
}

// GetByIDInAccountForUpdate is GetByIDInAccounts for one account, holding
// the identity's row lock until the transaction ends. The same rules apply:
// the id is a server-held reference, never caller input.
func (r *IdentityRepository) GetByIDInAccountForUpdate(ctx context.Context, id, accountID string) (*domain.Identity, error) {
	if !hasTx(ctx) {
		return nil, errors.New("GetByIDInAccountForUpdate requires a transaction")
	}
	identity := &domain.Identity{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(identity).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		For("UPDATE").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}
	return identity, nil
}

// GetByIDInAccountForShare is GetByIDInAccountForUpdate with a share lock: an
// update of the identity, such as a change of its key, waits until the
// transaction ends, while other share and foreign-key locks do not. The same
// rules apply: the id is a server-held reference, never caller input.
func (r *IdentityRepository) GetByIDInAccountForShare(ctx context.Context, id, accountID string) (*domain.Identity, error) {
	if !hasTx(ctx) {
		return nil, errors.New("GetByIDInAccountForShare requires a transaction")
	}
	identity := &domain.Identity{}
	err := dbOrTx(ctx, r.db).NewSelect().Model(identity).
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		For("SHARE").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity: %w", err)
	}
	return identity, nil
}

// GetLinkedByID loads the identity an OAuth client's registration links to
// (oauth_clients.identity_id), in whatever tenant it lives. Unscoped on
// purpose: the tenant is what the caller is trying to learn, and the link was
// written by an administrator inside that identity's own tenant (the client
// create handler refuses a foreign identity_id). Never pass a caller-supplied
// id here; caller input belongs on GetByID, which pins the tenant.
func (r *IdentityRepository) GetLinkedByID(ctx context.Context, id string) (*domain.Identity, error) {
	identity := &domain.Identity{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(identity).
		Where("id = ?", id).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get linked identity: %w", err)
	}
	return identity, nil
}

// GetByIDs returns identities with the given UUIDs, scoped to a tenant.
// Used for batch node enrichment in graph endpoints (issue #153) so a
// single query loads every identity referenced by a delegation chain
// instead of issuing one GetByID per node.
//
// Returns the rows that matched; missing IDs are silently dropped (the
// caller may filter ids belonging to other tenants, or pass IDs that
// have since been deleted — both are non-errors for graph rendering).
func (r *IdentityRepository) GetByIDs(ctx context.Context, ids []string, accountID, projectID string) ([]*domain.Identity, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	var identities []*domain.Identity
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(&identities).
		Where("id IN (?)", bun.List(ids)).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identities by ids: %w", err)
	}
	return identities, nil
}

// GetByExternalID retrieves an identity by external ID within a tenant.
func (r *IdentityRepository) GetByExternalID(ctx context.Context, externalID, accountID, projectID string) (*domain.Identity, error) {
	identity := &domain.Identity{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(identity).
		Where("external_id = ?", externalID).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by external_id: %w", err)
	}
	return identity, nil
}

// CountByOriginAndStatus counts an account's identities of one origin in one
// status, across its projects: the per-account first-contact cap. Served by
// the partial origin index (migration 035).
func (r *IdentityRepository) CountByOriginAndStatus(ctx context.Context, accountID string, origin domain.Origin, status domain.IdentityStatus) (int, error) {
	n, err := dbOrTx(ctx, r.db).NewSelect().Model((*domain.Identity)(nil)).
		Where("account_id = ?", accountID).
		Where("origin = ?", origin).
		Where("origin <> 'native'").
		Where("status = ?", status).
		Count(ctx)
	if err != nil {
		return 0, fmt.Errorf("failed to count identities: %w", err)
	}
	return int(n), nil
}

// GetByOriginAndMetadata returns the oldest identity in a tenant with the
// given origin whose metadata contains doc (JSONB containment, served by the
// metadata GIN index). sql.ErrNoRows (wrapped) when there is none.
func (r *IdentityRepository) GetByOriginAndMetadata(ctx context.Context, accountID, projectID string, origin domain.Origin, doc map[string]any) (*domain.Identity, error) {
	raw, err := json.Marshal(doc)
	if err != nil {
		return nil, fmt.Errorf("failed to encode metadata filter: %w", err)
	}
	identity := &domain.Identity{}
	err = dbOrTx(ctx, r.db).NewSelect().Model(identity).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("origin = ?", origin).
		Where("metadata @> ?::jsonb", string(raw)).
		OrderExpr("created_at, id").
		Limit(1).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by metadata: %w", err)
	}
	return identity, nil
}

// metadataKeyMatchSQL is one key's check of the metadata set filters: true
// when metadata[key] is a string in the value list, or an array with a string
// element in it. A number, bool, object or null under the key, or an absent
// key, never matches, so the check is never NULL and NOT of it is safe.
//
// It is one hashed `= ANY(text[])` per key rather than one `metadata @>`
// containment per term: with ~2000 terms over a 20k-row inbox, per-term
// containment ran ~15s per statement (every row against every term), this
// ~0.1s. It does not use the GIN index on metadata, so it costs a pass over
// the tenant's rows (~50ms for a 20k-row inbox) however few terms there are;
// a small metadata_any uses metadataContainmentSQL instead.
const metadataKeyMatchSQL = `EXISTS (SELECT 1 FROM jsonb_array_elements(` +
	`CASE jsonb_typeof(metadata -> ?) WHEN 'array' THEN metadata -> ? WHEN 'string' THEN jsonb_build_array(metadata -> ?) END` +
	`) AS mt(v) WHERE jsonb_typeof(mt.v) = 'string' AND mt.v #>> '{}' = ANY(?::text[]))`

// metadataContainmentSQL is one term of a small metadata_any, checked as two
// GIN-indexable containments: metadata[key] is the string value, or an array
// with that string element. It matches exactly the rows metadataKeyMatchSQL
// does for the term ({"k":["v"]} contains neither {"k":"v"} nor a nested
// ["v"], and a number, bool, object or null never contains a string).
const metadataContainmentSQL = `metadata @> ?::jsonb OR metadata @> ?::jsonb`

// metadataAnyContainmentMaxTerms is the largest metadata_any rendered as
// per-term containments, which a BitmapOr over the GIN index on metadata
// serves: over a 20k-row inbox, 1 term takes ~1ms there against ~50ms as a
// set lookup, and the two forms cost the same around 64 terms; beyond that
// the containments grow without bound (~2s at 256). metadata_none always uses
// the set lookup: a negation cannot use the index.
const metadataAnyContainmentMaxTerms = 32

// applyMetadataTerms ANDs onto q the metadata set filters: for Any, one
// parenthesised OR group, of two containments per term when there are at most
// metadataAnyContainmentMaxTerms terms (see metadataContainmentSQL), else of
// one set lookup per distinct key (see metadataKeyMatchSQL); for None, the
// set-lookup group negated. Keys and values are bound arguments that bun
// renders as escaped literals, never SQL text.
func applyMetadataTerms(q *bun.SelectQuery, f domain.MetadataTermFilter) (*bun.SelectQuery, error) {
	anyKeys, err := metadataTermsByKey(f.Any)
	if err != nil {
		return nil, err
	}
	noneKeys, err := metadataTermsByKey(f.None)
	if err != nil {
		return nil, err
	}
	orGroup := func(byKey []metadataKeyValues) func(*bun.SelectQuery) *bun.SelectQuery {
		return func(g *bun.SelectQuery) *bun.SelectQuery {
			for _, kv := range byKey {
				g = g.WhereOr(metadataKeyMatchSQL, kv.key, kv.key, kv.key, pgdialect.Array(kv.values))
			}
			return g
		}
	}
	switch {
	case len(f.Any) > 0 && len(f.Any) <= metadataAnyContainmentMaxTerms:
		q = q.WhereGroup(" AND ", func(g *bun.SelectQuery) *bun.SelectQuery {
			for _, t := range f.Any {
				scalar, _ := json.Marshal(map[string]string{t.Key: t.Value})
				array, _ := json.Marshal(map[string][]string{t.Key: {t.Value}})
				g = g.WhereOr(metadataContainmentSQL, string(scalar), string(array))
			}
			return g
		})
	case len(anyKeys) > 0:
		q = q.WhereGroup(" AND ", orGroup(anyKeys))
	}
	if len(noneKeys) > 0 {
		q = q.WhereGroup(" AND NOT ", orGroup(noneKeys))
	}
	return q, nil
}

// metadataKeyValues is the values one metadata key is matched against.
type metadataKeyValues struct {
	key    string
	values []string
}

// metadataTermsByKey validates the terms and groups them by key, in
// first-seen order so the rendered SQL is deterministic.
func metadataTermsByKey(terms []domain.MetadataMatch) ([]metadataKeyValues, error) {
	if len(terms) > domain.MaxMetadataTermValues {
		return nil, fmt.Errorf("%w: at most %d allowed, got %d", domain.ErrTooManyMetadataTerms, domain.MaxMetadataTermValues, len(terms))
	}
	var out []metadataKeyValues
	idx := map[string]int{}
	for _, t := range terms {
		if err := domain.ValidateMetadataMatch(t); err != nil {
			return nil, err
		}
		i, ok := idx[t.Key]
		if !ok {
			i = len(out)
			idx[t.Key] = i
			out = append(out, metadataKeyValues{key: t.Key})
		}
		out[i].values = append(out[i].values, t.Value)
	}
	return out, nil
}

// GetByWIMSEURI retrieves an identity by its WIMSE URI, scoped to tenant.
func (r *IdentityRepository) GetByWIMSEURI(ctx context.Context, wimseURI, accountID, projectID string) (*domain.Identity, error) {
	identity := &domain.Identity{}
	db := dbOrTx(ctx, r.db)
	err := db.NewSelect().Model(identity).
		Where("wimse_uri = ?", wimseURI).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity by wimse_uri: %w", err)
	}
	return identity, nil
}

// List returns identities for a tenant, optionally filtered by identity_type(s),
// label, and metadata.
//
// The label parameter accepts "key:value" format (e.g. "product:guardrails") and
// filters using JSONB containment: labels @> {"key": "value"}.
//
// The metadata parameter accepts either "key" — key presence (jsonb_exists) — or
// "key:value" — containment (metadata @> {"key": "value"}). Key-presence is used
// e.g. to list identities that have a redteam_target object configured, whose
// value is not a scalar and so can't be matched by containment.
// metadataTerms holds the any-of and none-of filters: an identity is kept when,
// for at least one Any term, metadata[key] is the string value or an array
// containing it, and no None term matches that way. Each group is AND'ed with
// every other filter. A small Any group is GIN-indexed containments, anything
// else one hashed text-set check per distinct key (see applyMetadataTerms).
// The origin filter accepts an exact ecosystem (e.g. "okta") or the sentinel
// "external" — any non-native (discovered) provenance. The status filter is an
// exact lifecycle match (e.g. "discovered") — the discovery adoption inbox is
// status="discovered". Both are independent of the legacy is_active boolean.
// parentIdentityID, when set, keeps only the identities that identity
// registered (its direct children); the caller validates it as a UUID.
func (r *IdentityRepository) List(ctx context.Context, accountID, projectID string, identityTypes []string, label string, trustLevels []string, isActive, search, metadata string, metadataTerms domain.MetadataTermFilter, identityClass, origin string, statuses []string, ownerUserID, ownerless, parentIdentityID string, limit, offset int) ([]*domain.Identity, int, error) {
	var identities []*domain.Identity
	db := dbOrTx(ctx, r.db)
	q := db.NewSelect().Model(&identities).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		// Adopted identities sort by when they were adopted, not when a
		// connector first saw them (migration 045); everything else keeps its
		// creation time. id breaks ties so offset pagination is stable.
		OrderExpr("COALESCE(adopted_at, created_at) DESC, id DESC")

	if len(identityTypes) == 1 {
		q = q.Where("identity_type = ?", identityTypes[0])
	} else if len(identityTypes) > 1 {
		q = q.Where("identity_type IN (?)", bun.List(identityTypes))
	}
	if label != "" {
		parts := strings.SplitN(label, ":", 2)
		if len(parts) != 2 || parts[0] == "" {
			return nil, 0, fmt.Errorf("invalid label format: expected non-empty-key:value, got %q", label)
		}
		labelJSON, _ := json.Marshal(map[string]string{parts[0]: parts[1]})
		q = q.Where("labels @> ?::jsonb", string(labelJSON))
	}
	if metadata != "" {
		parts := strings.SplitN(metadata, ":", 2)
		if parts[0] == "" {
			return nil, 0, fmt.Errorf("invalid metadata filter: expected key or key:value, got %q", metadata)
		}
		if len(parts) == 2 {
			metaJSON, _ := json.Marshal(map[string]string{parts[0]: parts[1]})
			q = q.Where("metadata @> ?::jsonb", string(metaJSON))
		} else {
			// key-presence: identities whose metadata has this top-level key.
			q = q.Where("jsonb_exists(metadata, ?)", parts[0])
		}
	}
	if len(metadataTerms.Any) > 0 || len(metadataTerms.None) > 0 {
		var err error
		if q, err = applyMetadataTerms(q, metadataTerms); err != nil {
			return nil, 0, err
		}
	}
	switch identityClass {
	case "custom":
		q = q.Where("NOT jsonb_exists(metadata, 'created_via')")
	case "code_agent":
		q = q.Where("jsonb_exists(metadata, 'created_via')")
	}
	if len(trustLevels) == 1 {
		q = q.Where("trust_level = ?", trustLevels[0])
	} else if len(trustLevels) > 1 {
		q = q.Where("trust_level IN (?)", bun.List(trustLevels))
	}
	if origin != "" {
		if origin == "external" {
			q = q.Where("origin <> ?", string(domain.OriginNative))
		} else {
			q = q.Where("origin = ?", origin)
		}
	}
	if len(statuses) == 1 {
		q = q.Where("status = ?", statuses[0])
	} else if len(statuses) > 1 {
		q = q.Where("status IN (?)", bun.List(statuses))
	} else {
		// Default exclusion: 'discovered' is a pre-governance state — no
		// credential, no owner required. These live in the Adoption Inbox
		// (which sends status=discovered explicitly). All other callers see
		// only governed identities by default.
		q = q.Where("status <> ?", string(domain.IdentityStatusDiscovered))
	}
	if ownerUserID != "" {
		q = q.Where("owner_user_id = ?", ownerUserID)
	}
	if ownerless != "" {
		if isOwnerless, err := strconv.ParseBool(ownerless); err == nil && isOwnerless {
			q = q.Where("(owner_user_id IS NULL OR owner_user_id = '')")
		}
	}
	if parentIdentityID != "" {
		q = q.Where("parent_identity_id = ?", parentIdentityID)
	}
	if isActive != "" {
		if active, err := strconv.ParseBool(isActive); err == nil {
			if active {
				q = q.Where("status = 'active'")
			} else {
				q = q.Where("status != 'active'")
			}
		}
	}
	if search != "" {
		if _, err := uuid.Parse(search); err == nil {
			q = q.Where("(id = ? OR external_id = ?)", search, search)
		} else {
			searchPattern := "%" + search + "%"
			q = q.Where("(name ILIKE ? OR external_id ILIKE ?)", searchPattern, searchPattern)
		}
	}

	total, err := q.Count(ctx)
	if err != nil {
		return nil, 0, fmt.Errorf("failed to count identities: %w", err)
	}

	if limit > 0 {
		q = q.Limit(int64(limit))
	}
	if offset > 0 {
		q = q.Offset(int64(offset))
	}

	if err := q.Scan(ctx); err != nil {
		return nil, 0, fmt.Errorf("failed to list identities: %w", err)
	}
	return identities, int(total), nil
}

// ListByOwnerForOffboard returns every not-yet-deactivated identity owned by
// ownerUserID within accountID — deliberately ACROSS ALL PROJECTS, unlike List:
// offboarding a human must sweep every project the
// account has, mirroring the (owner_user_id, account_id) scoping of the
// revoke_credentials_by_owner cascade (migration 041). No status default is
// applied beyond excluding already-deactivated rows: discovered/pending/
// suspended/expired identities all transition legally to deactivated
// (domain.CanTransitionTo), and an offboarding must not leave a suspended or
// discovered row able to return to service later.
//
// Both arguments are required: identities.owner_user_id is NOT NULL, so
// ownerless identities store the empty string and a blank owner would match
// every one of them (the same footgun the service-layer and SQL guards on the
// credential cascade close — see RevokeAllActiveForOwner).
func (r *IdentityRepository) ListByOwnerForOffboard(ctx context.Context, ownerUserID, accountID string) ([]*domain.Identity, error) {
	if strings.TrimSpace(ownerUserID) == "" || strings.TrimSpace(ownerUserID) != ownerUserID ||
		strings.TrimSpace(accountID) == "" || strings.TrimSpace(accountID) != accountID {
		return nil, fmt.Errorf(
			"ListByOwnerForOffboard requires trimmed, non-empty owner_user_id and account_id (got owner=%q account=%q): "+
				"an empty owner matches every ownerless identity in the account, and a padded one silently matches nothing",
			ownerUserID, accountID)
	}

	var identities []*domain.Identity
	err := dbOrTx(ctx, r.db).NewSelect().Model(&identities).
		Where("account_id = ?", accountID).
		Where("owner_user_id = ?", ownerUserID).
		// A deactivated identity still marked cascade_pending is listed too:
		// its deactivation cascade did not finish, and the retry finishes it.
		Where("(status <> ? OR cascade_pending_at IS NOT NULL)", string(domain.IdentityStatusDeactivated)).
		OrderExpr("created_at ASC").
		Scan(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to list identities for owner %s in account %s: %w", ownerUserID, accountID, err)
	}
	return identities, nil
}

// ListByExternalIDs fetches identities by external_id within a tenant. external_id
// is UNIQUE per (account, project) and indexed, so this is an indexed lookup. Used
// to hydrate the parent agents of sub-agents that landed on a list page without
// their parent, so a paginated caller can still nest them. It deliberately applies
// no status/class filter: a sub-agent's parent must resolve even when the parent
// would otherwise be filtered out (e.g. deactivated).
func (r *IdentityRepository) ListByExternalIDs(ctx context.Context, accountID, projectID string, externalIDs []string) ([]*domain.Identity, error) {
	if len(externalIDs) == 0 {
		return nil, nil
	}
	var identities []*domain.Identity
	db := dbOrTx(ctx, r.db)
	if err := db.NewSelect().Model(&identities).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("external_id IN (?)", bun.List(externalIDs)).
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("failed to list identities by external_ids: %w", err)
	}
	return identities, nil
}

// FacetValue is a single value+count pair in a faceted aggregation.
type FacetValue struct {
	Value string `json:"value"`
	Count int    `json:"count"`
}

// IdentityFacets holds grouped counts for identity filter dimensions.
type IdentityFacets struct {
	IdentityTypes   []FacetValue `json:"identity_types"`
	TrustLevels     []FacetValue `json:"trust_levels"`
	Statuses        []FacetValue `json:"statuses"`
	IdentityClasses []FacetValue `json:"identity_classes"`
	CreatedBy       []FacetValue `json:"created_by"`
	// Origins is the provenance breakdown (native vs each discovery ecosystem).
	Origins []FacetValue `json:"origins"`
	// Ownerless is the count of identities with no human owner — the headline
	// discovery posture signal (an orphaned/never-adopted identity). Derived
	// from owner_user_id being empty (identity-lifecycle.md "ownerless").
	Ownerless int `json:"ownerless"`
	// Discovered is the count of discovered (pre-governance) identities —
	// shown in the identity page banner linking to the adoption inbox.
	Discovered int `json:"discovered"`
}

// GetFacets returns grouped counts for each filterable dimension, scoped to a tenant.
// Discovered agents are excluded — they are pre-governance and surfaced separately
// in the adoption inbox. Facet counts reflect the registered inventory only.
func (r *IdentityRepository) GetFacets(ctx context.Context, accountID, projectID string) (*IdentityFacets, error) {
	db := dbOrTx(ctx, r.db)
	facets := &IdentityFacets{}
	excludeDiscovered := string(domain.IdentityStatusDiscovered)

	// identity_type
	var typeFacets []FacetValue
	err := db.NewSelect().TableExpr("identities").
		ColumnExpr("identity_type AS value").
		ColumnExpr("COUNT(*) AS count").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status <> ?", excludeDiscovered).
		GroupExpr("identity_type").
		OrderExpr("count DESC").
		Scan(ctx, &typeFacets)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity_type facets: %w", err)
	}
	facets.IdentityTypes = typeFacets

	// trust_level
	var trustFacets []FacetValue
	err = db.NewSelect().TableExpr("identities").
		ColumnExpr("trust_level AS value").
		ColumnExpr("COUNT(*) AS count").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status <> ?", excludeDiscovered).
		GroupExpr("trust_level").
		OrderExpr("count DESC").
		Scan(ctx, &trustFacets)
	if err != nil {
		return nil, fmt.Errorf("failed to get trust_level facets: %w", err)
	}
	facets.TrustLevels = trustFacets

	// status (excludes discovered — those are counted separately for the banner)
	var statusFacets []FacetValue
	err = db.NewSelect().TableExpr("identities").
		ColumnExpr("status AS value").
		ColumnExpr("COUNT(*) AS count").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status <> ?", excludeDiscovered).
		GroupExpr("status").
		OrderExpr("count DESC").
		Scan(ctx, &statusFacets)
	if err != nil {
		return nil, fmt.Errorf("failed to get status facets: %w", err)
	}
	facets.Statuses = statusFacets

	// identity class (custom vs code_agent, based on metadata.created_via)
	var classFacets []FacetValue
	err = db.NewSelect().TableExpr("identities").
		ColumnExpr("CASE WHEN jsonb_exists(metadata, 'created_via') THEN 'code_agent' ELSE 'custom' END AS value").
		ColumnExpr("COUNT(*) AS count").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status <> ?", excludeDiscovered).
		GroupExpr("CASE WHEN jsonb_exists(metadata, 'created_via') THEN 'code_agent' ELSE 'custom' END").
		OrderExpr("count DESC").
		Scan(ctx, &classFacets)
	if err != nil {
		return nil, fmt.Errorf("failed to get identity_class facets: %w", err)
	}
	facets.IdentityClasses = classFacets

	// created_by (owner_user_id)
	var createdByFacets []FacetValue
	err = db.NewSelect().TableExpr("identities").
		ColumnExpr("COALESCE(NULLIF(owner_user_id, ''), created_by) AS value").
		ColumnExpr("COUNT(*) AS count").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status <> ?", excludeDiscovered).
		Where("COALESCE(NULLIF(owner_user_id, ''), created_by) != ''").
		GroupExpr("COALESCE(NULLIF(owner_user_id, ''), created_by)").
		OrderExpr("count DESC").
		Scan(ctx, &createdByFacets)
	if err != nil {
		return nil, fmt.Errorf("failed to get created_by facets: %w", err)
	}
	facets.CreatedBy = createdByFacets

	// origin (provenance: native vs each discovery ecosystem)
	var originFacets []FacetValue
	err = db.NewSelect().TableExpr("identities").
		ColumnExpr("origin AS value").
		ColumnExpr("COUNT(*) AS count").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status <> ?", excludeDiscovered).
		GroupExpr("origin").
		OrderExpr("count DESC").
		Scan(ctx, &originFacets)
	if err != nil {
		return nil, fmt.Errorf("failed to get origin facets: %w", err)
	}
	facets.Origins = originFacets

	// ownerless count — scoped to governed (non-discovered) live identities.
	ownerless, err := db.NewSelect().TableExpr("identities").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("COALESCE(owner_user_id, '') = ''").
		Where("status <> ?", excludeDiscovered).
		Where("status != ?", string(domain.IdentityStatusDeactivated)).
		Where("status != ?", string(domain.IdentityStatusExpired)).
		Count(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get ownerless count: %w", err)
	}
	facets.Ownerless = int(ownerless)

	// discovered count — separate from the registered facets above.
	discovered, err := db.NewSelect().TableExpr("identities").
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status = ?", excludeDiscovered).
		Count(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to get discovered count: %w", err)
	}
	facets.Discovered = int(discovered)

	return facets, nil
}

// Update saves changes to an existing identity. Participates in a caller-
// provided transaction via postgres.WithTx(ctx, tx); falls through to a
// single auto-commit update otherwise.

// Delete removes an identity.
//
// The pre-DELETE UPDATE stamps modified_by so the AFTER DELETE trigger can
// read the actor from OLD.modified_by. Its error is propagated rather than
// swallowed: in Postgres, a failed statement inside a transaction aborts
// the whole tx, so the subsequent DELETE would fail with a generic
// "current transaction is aborted" message that loses the original cause.
// Outside a tx the same propagation just makes a benign-looking failure
// loud — that's still preferable to silently triggering audit gaps.
func (r *IdentityRepository) Delete(ctx context.Context, id, accountID, projectID string) error {
	db := dbOrTx(ctx, r.db)
	if callerID := middleware.GetCallerName(ctx); callerID != "" {
		if _, err := db.NewUpdate().
			TableExpr("identities").
			Set("modified_by = ?", callerID).
			Where("id = ? AND account_id = ? AND project_id = ?", id, accountID, projectID).
			Exec(ctx); err != nil {
			return fmt.Errorf("failed to stamp modified_by before delete: %w", err)
		}
	}
	_, err := db.NewDelete().
		TableExpr("identities").
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Exec(ctx)
	if err != nil {
		return fmt.Errorf("failed to delete identity: %w", err)
	}
	return nil
}

// DeactivateIfActive atomically flips status to 'deactivated' iff the row
// is still 'active', returning the post-update identity row and a boolean
// indicating whether this caller won the claim. Used by the cleanup
// worker's expiry sweep so that concurrent replicas don't both run the
// deactivation cascade for the same identity — only the worker whose UPDATE
// matched a still-active row gets back claimed=true and proceeds to fire
// the credential / API-key revocation + lifecycle CAE signal. The signal
// type depends on the caller's reason: the expiry sweep emits
// SignalTypeIdentityExpired; admin-initiated deactivation emits the
// generic SignalTypeRetirement.
//
// Callers that fail the claim (claimed=false) MUST silently skip; the row
// was either already deactivated by another replica or by a parallel admin
// action, and the cascade for that transition has already run (or is
// running) on that other path.
func (r *IdentityRepository) DeactivateIfActive(ctx context.Context, id, accountID, projectID string) (claimed bool, identity *domain.Identity, err error) {
	db := dbOrTx(ctx, r.db)
	identity = &domain.Identity{}
	// modified_by must be set in the UPDATE itself — the audit trigger
	// reads NEW.modified_by, so a caller_name on the context only reaches
	// the audit log when it's written into this row's column.
	// cascade_pending_at is set in the same UPDATE: the caller walks the
	// identities below this one next, and a walk that does not finish is
	// resumed from the mark (docs/identity-tree.md).
	q := db.NewUpdate().Model(identity).
		Set("status = ?", string(domain.IdentityStatusDeactivated)).
		Set("cascade_pending_at = now()").
		Set("updated_at = ?", time.Now())
	if callerID := middleware.GetCallerName(ctx); callerID != "" {
		q = q.Set("modified_by = ?", callerID)
	}
	res, err := q.
		Where("id = ?", id).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("status = ?", string(domain.IdentityStatusActive)).
		Returning("*").
		Exec(ctx)
	if err != nil {
		return false, nil, fmt.Errorf("deactivate-if-active: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return false, nil, fmt.Errorf("deactivate-if-active rows: %w", err)
	}
	if n == 0 {
		return false, nil, nil
	}
	return true, identity, nil
}

// notApprovalChannel is the predicate the discovery sweeps (prune, release,
// purge) add so they never touch an approval channel: an identity whose
// sub_type is approval_channel. No scope makes an identity one.
const notApprovalChannel = `identities.sub_type IS DISTINCT FROM 'approval_channel'`

// DeactivateStaleDiscovered flips to 'deactivated' every still-`discovered`
// identity of the account, in any project (ADR 0009 Amendment 2 (f)), from
// the given (origin, source_id) whose updated_at predates
// notSeenSince — the rows a connector sync no longer reported. It is a bulk
// status flip (discovered rows hold no credential, so nothing to cascade); the
// caller_name on the context stamps modified_by so the audit trigger records who
// pruned. Scoped by source_id so one connector's sweep never touches another's
// agents of the same origin. A non-empty agentSubtypes further limits it to
// rows whose metadata.agent_subtype is one of those values, matched as the
// metadata filters match; a row without that key is left alone. Returns the
// number of rows deactivated.
func (r *IdentityRepository) DeactivateStaleDiscovered(ctx context.Context, accountID, origin, sourceID string, notSeenSince time.Time, agentSubtypes []string) (int, error) {
	db := dbOrTx(ctx, r.db)
	q := db.NewUpdate().
		TableExpr("identities").
		Set("status = ?", string(domain.IdentityStatusDeactivated)).
		Set("updated_at = ?", time.Now())
	if callerID := middleware.GetCallerName(ctx); callerID != "" {
		q = q.Set("modified_by = ?", callerID)
	}
	q = q.
		Where("account_id = ?", accountID).
		Where("origin = ?", origin).
		Where("source_id = ?", sourceID).
		Where("status = ?", string(domain.IdentityStatusDiscovered)).
		Where("updated_at < ?", notSeenSince).
		Where(notApprovalChannel)
	if len(agentSubtypes) > 0 {
		const key = "agent_subtype"
		q = q.Where(metadataKeyMatchSQL, key, key, key, pgdialect.Array(agentSubtypes))
	}
	res, err := q.Exec(ctx)
	if err != nil {
		return 0, fmt.Errorf("deactivate stale discovered: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("deactivate stale discovered rows: %w", err)
	}
	return int(n), nil
}

// ReleaseDiscoveredSource clears source_id on every still-`discovered` identity
// of the account, in any project (ADR 0009 Amendment 2 (f)), belonging to
// (origin, source_id), returning the number of rows released.
//
// Called when a discovery connector is deleted. Reconcile adopts a source_id
// only onto a row that has none — it never overwrites one, so that a live
// connector cannot claim another live connector's rows. That guard is right,
// but it leaves a deleted connector's rows pointing at it forever: the
// connector never syncs again, and prune is scoped `WHERE source_id = ?`, so
// nothing can sweep them. Releasing the claim at delete time lets the existing
// adopt-when-empty branch hand those rows to whichever connector rediscovers
// them next.
//
// Only `discovered` rows are touched. An adopted or dismissed identity keeps
// its source_id as provenance — it is outside prune scope anyway, so a stale
// pointer there is a historical record, not a leak.
func (r *IdentityRepository) ReleaseDiscoveredSource(ctx context.Context, accountID, origin, sourceID string) (int, error) {
	db := dbOrTx(ctx, r.db)
	q := db.NewUpdate().
		TableExpr("identities").
		Set("source_id = ?", "").
		Set("updated_at = ?", time.Now())
	if callerID := middleware.GetCallerName(ctx); callerID != "" {
		q = q.Set("modified_by = ?", callerID)
	}
	res, err := q.
		Where("account_id = ?", accountID).
		Where("origin = ?", origin).
		Where("source_id = ?", sourceID).
		Where("status = ?", string(domain.IdentityStatusDiscovered)).
		Where(notApprovalChannel).
		Exec(ctx)
	if err != nil {
		return 0, fmt.Errorf("release discovered source: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("release discovered source rows: %w", err)
	}
	return int(n), nil
}

// PurgeDiscoveredSource hard-deletes every still-`discovered` identity of the
// account, in any project (ADR 0009 Amendment 2 (f)), belonging to (origin,
// source_id), returning the number of rows removed.
//
// Called when a discovery connector is deleted: the agents it found are
// inventory belonging to that connection, so removing the connection removes
// them. A `discovered` row carries no owner and no
// credentials — nothing cascades — so this is a plain delete rather than the
// deactivation cascade a real identity would need.
//
// DELETE rather than a status flip on purpose. `deactivated` is terminal
// (CanTransitionTo allows only →active) and reconcile never touches lifecycle,
// so a deactivated row would be resurrected by nothing: re-adding the same
// connector would rediscover the agent, reconcile onto the dead row, and leave
// it invisible forever. Deleting lets a re-added connector recreate it cleanly.
//
// Only `discovered` rows are removed. Anything a human has acted on — `pending`
// (owner assigned), `active`, `suspended` — has graduated past inventory and is
// left alone; retiring those is a deliberate identity-lifecycle decision, not a
// side effect of removing a connector.
//
// modified_by is stamped immediately before the delete because the audit trigger
// reads OLD.modified_by on DELETE (see 012_identity_audit_trigger). Without it
// the audit row attributes the removal to whoever last touched the identity
// rather than to the purge. The audit log therefore survives the row.
func (r *IdentityRepository) PurgeDiscoveredSource(ctx context.Context, accountID, origin, sourceID string) (int, error) {
	db := dbOrTx(ctx, r.db)

	// The stamp and the delete MUST match on exactly the same rows: a wider
	// delete would remove identities the stamp never attributed, and a narrower
	// one would leave rows stamped-but-present. bun.QueryBuilder is the shared
	// interface over UpdateQuery and DeleteQuery, so both take their predicate
	// from this one definition rather than from two lists kept in step by hand.
	scope := func(qb bun.QueryBuilder) bun.QueryBuilder {
		return qb.Where("account_id = ?", accountID).
			Where("origin = ?", origin).
			Where("source_id = ?", sourceID).
			Where("status = ?", string(domain.IdentityStatusDiscovered)).
			Where(notApprovalChannel)
	}

	if callerID := middleware.GetCallerName(ctx); callerID != "" {
		stamp := db.NewUpdate().TableExpr("identities").Set("modified_by = ?", callerID)
		scope(stamp.QueryBuilder())
		if _, err := stamp.Exec(ctx); err != nil {
			return 0, fmt.Errorf("stamp modified_by before purge: %w", err)
		}
	}

	del := db.NewDelete().TableExpr("identities")
	scope(del.QueryBuilder())
	res, err := del.Exec(ctx)
	if err != nil {
		return 0, fmt.Errorf("purge discovered source: %w", err)
	}
	n, err := res.RowsAffected()
	if err != nil {
		return 0, fmt.Errorf("purge discovered source rows: %w", err)
	}
	return int(n), nil
}

// ListExpiredActive returns identities whose expires_at has passed while
// their status is still 'active'. Used by the cleanup worker's identity
// sweep. The partial index on (expires_at) WHERE status='active' makes
// this scan O(expired-rows), not O(all-identities).
func (r *IdentityRepository) ListExpiredActive(ctx context.Context, now time.Time) ([]*domain.Identity, error) {
	var identities []*domain.Identity
	db := dbOrTx(ctx, r.db)
	if err := db.NewSelect().Model(&identities).
		Where("expires_at IS NOT NULL").
		Where("expires_at < ?", now).
		Where("status = ?", string(domain.IdentityStatusActive)).
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("list expired identities: %w", err)
	}
	return identities, nil
}

// ListExpiringSoon returns identities whose expires_at falls within the given
// window (now..now+within). Used by GET /expiring-soon. Excludes already-
// deactivated identities so the result reflects what is *about to* expire,
// not what already has.
func (r *IdentityRepository) ListExpiringSoon(ctx context.Context, accountID, projectID string, now time.Time, within time.Duration) ([]*domain.Identity, error) {
	var identities []*domain.Identity
	db := dbOrTx(ctx, r.db)
	if err := db.NewSelect().Model(&identities).
		Where("account_id = ?", accountID).
		Where("project_id = ?", projectID).
		Where("expires_at IS NOT NULL").
		Where("expires_at >= ?", now).
		Where("expires_at <= ?", now.Add(within)).
		Where("status = ?", string(domain.IdentityStatusActive)).
		Order("expires_at ASC").
		Scan(ctx); err != nil {
		return nil, fmt.Errorf("list expiring identities: %w", err)
	}
	return identities, nil
}
