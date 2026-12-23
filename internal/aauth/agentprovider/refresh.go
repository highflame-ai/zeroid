package agentprovider

import (
	"context"
	"database/sql"
	"encoding/base64"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/lestrrat-go/jwx/v4/jwa"
	"github.com/lestrrat-go/jwx/v4/jws"
	"github.com/rs/zerolog/log"
	"github.com/uptrace/bun"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/service"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// The two-key refresh (bootstrap draft, Refresh Patterns): an agent key that
// enrolled at /ap/token with a platform token is the durable key. To refresh,
// it signs a naming JWT delegating to a fresh ephemeral key, which signs the
// request under the jkt-jwt Signature-Key scheme; the new agent token binds
// the ephemeral key. No platform token is presented, so everything it proved
// is re-checked from the enrollment: the issuer row and binding still map the
// subject to the same identity, no agent token of the enrollment has been
// revoked, and the enrollment is younger than aauth.agent_provider.enrollment_ttl_seconds.
// A policy opts in by listing aauth_refresh. A workload can always enroll
// again with a fresh platform token instead.

// pathRefresh is the two-key refresh endpoint.
const pathRefresh = "/ap/refresh"

// defaultEnrollmentTTL is how long an enrollment may refresh before its key
// must enroll again with a platform token, when none is configured.
const defaultEnrollmentTTL = 8 * time.Hour

// namingJWTType is the typ of a jkt-jwt naming JWT whose thumbprint is
// SHA-256; its iss is jktURNPrefix and the thumbprint.
const (
	namingJWTType = "jkt-s256+jwt"
	jktURNPrefix  = "urn:jkt:sha-256:"
)

// maxNamingJWTLifetime is the furthest ahead a naming JWT may expire: replay
// state is kept until it does.
const maxNamingJWTLifetime = 10 * time.Minute

// delegation is a verified naming JWT: the durable key and the ephemeral key
// it delegated to.
type delegation struct {
	durable, ephemeral aauth.JWK
	durableJKT         string
	jti                string
	exp                time.Time
}

// verifyNamingJWT checks a jkt-jwt naming JWT (signature-key draft, jkt-jwt
// scheme): typ, the header jwk and its alg, iss equal to the jwk's thumbprint
// URI, the signature under that key, iat and exp (bounded), a jti, and the
// ephemeral key in cnf.jwk.
func verifyNamingJWT(raw string, now time.Time) (*delegation, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return nil, errors.New("not a compact JWS")
	}
	hb, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return nil, errors.New("unreadable header")
	}
	var hdr struct {
		Typ string     `json:"typ"`
		Alg string     `json:"alg"`
		JWK *aauth.JWK `json:"jwk"`
	}
	if err := json.Unmarshal(hb, &hdr); err != nil || hdr.JWK == nil {
		return nil, errors.New("the header needs typ, alg and jwk")
	}
	if hdr.Typ != namingJWTType {
		return nil, fmt.Errorf("typ is %q, not %s", hdr.Typ, namingJWTType)
	}
	durable := *hdr.JWK
	if hdr.Alg != durable.Alg() || !slices.Contains(aauth.SupportedAlgs, hdr.Alg) {
		return nil, fmt.Errorf("alg %q must be the jwk's, and one of %s", hdr.Alg, strings.Join(aauth.SupportedAlgs, ", "))
	}
	pub, err := durable.PublicKey()
	if err != nil {
		return nil, fmt.Errorf("header jwk: %w", err)
	}
	alg, ok := jwa.LookupSignatureAlgorithm(hdr.Alg)
	if !ok {
		return nil, fmt.Errorf("alg %q is not known", hdr.Alg)
	}
	payload, err := jws.Verify([]byte(raw), jws.WithKey(alg, pub))
	if err != nil {
		return nil, fmt.Errorf("signature: %w", err)
	}
	var claims struct {
		Iss string `json:"iss"`
		Iat *int64 `json:"iat"`
		Exp *int64 `json:"exp"`
		JTI string `json:"jti"`
		Cnf struct {
			JWK *aauth.JWK `json:"jwk"`
		} `json:"cnf"`
	}
	if err := json.Unmarshal(payload, &claims); err != nil {
		return nil, errors.New("unreadable claims")
	}
	durableJKT, err := durable.Thumbprint()
	if err != nil {
		return nil, err
	}
	switch {
	case claims.Iss != jktURNPrefix+durableJKT:
		return nil, errors.New("iss is not the header jwk's thumbprint URI")
	case claims.Iat == nil || claims.Exp == nil:
		return nil, errors.New("iat and exp are required")
	case claims.JTI == "" || len(claims.JTI) > 255:
		return nil, errors.New("a jti of at most 255 characters is required")
	case claims.Cnf.JWK == nil:
		return nil, errors.New("cnf.jwk is required")
	}
	exp, iat := time.Unix(*claims.Exp, 0), time.Unix(*claims.Iat, 0)
	switch {
	case !now.Before(exp):
		return nil, aauth.ErrAgentTokenExpired
	case exp.Sub(now) > maxNamingJWTLifetime+aauth.DefaultSignatureWindow:
		return nil, fmt.Errorf("exp is more than %v ahead", maxNamingJWTLifetime)
	case iat.Sub(now) > aauth.DefaultSignatureWindow:
		return nil, errors.New("iat is ahead of this server's clock")
	}
	ephemeral := *claims.Cnf.JWK
	if _, err := ephemeral.PublicKey(); err != nil {
		return nil, fmt.Errorf("cnf.jwk must be a public key with its alg, one of %s", strings.Join(aauth.SupportedAlgs, ", "))
	}
	if ej, err := ephemeral.Thumbprint(); err != nil || ej == durableJKT {
		return nil, errors.New("the ephemeral key must differ from the durable key")
	}
	return &delegation{durable: durable, ephemeral: ephemeral, durableJKT: durableJKT, jti: claims.JTI, exp: exp}, nil
}

// handleRefresh is POST /ap/refresh.
func (p *Server) handleRefresh(w http.ResponseWriter, r *http.Request) {
	now := p.now()
	var d *delegation
	_, _, ok := aauth.VerifySigned(w, r, maxBootstrapBody, p.authority, p.now(), "jkt-jwt", func(params map[string]any) (aauth.JWK, error) {
		raw, err := aauth.JWTParam(params, "jkt-jwt")
		if err != nil {
			return aauth.JWK{}, err
		}
		got, err := verifyNamingJWT(raw, now)
		if errors.Is(err, aauth.ErrAgentTokenExpired) {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeExpiredJWT, "the naming JWT has expired")
		}
		if err != nil {
			return aauth.JWK{}, aauth.SigErr(aauth.ErrCodeInvalidJWT, "naming JWT: %v", err)
		}
		d = got
		return got.ephemeral, nil
	})
	if !ok {
		return
	}
	token, ttl, err := p.refresh(r.Context(), d, now)
	respondIssued(w, r, token, ttl, err, failure{http.StatusInternalServerError, "server_error",
		"agent token refresh failed", "refresh"})
}

// enrollment is an aauth_enrollments row.
type enrollment struct {
	DurableJKT string         `bun:"durable_jkt"`
	IdentityID string         `bun:"identity_id"`
	AccountID  string         `bun:"account_id"`
	ProjectID  string         `bun:"project_id"`
	IssuerID   string         `bun:"issuer_id"`
	Subject    string         `bun:"subject"`
	RootJTI    string         `bun:"root_jti"`
	Claims     map[string]any `bun:"claims,type:jsonb"`
	ExpiresAt  time.Time      `bun:"expires_at"`
}

// notEnrolled is the one answer for every reason an enrollment cannot
// refresh: a durable key is pseudonymous, and a distinct answer would say
// which keys are enrolled. The reason goes to the log.
func notEnrolled(reason string) error {
	log.Info().Str("reason", reason).Msg("aauth: refresh refused")
	return &refusal{code: "denied", description: "this key cannot refresh; enroll again with a platform token"}
}

// refresh issues an agent token for d's ephemeral key on its durable key's
// enrollment.
func (p *Server) refresh(ctx context.Context, d *delegation, now time.Time) (string, int, error) {
	var e enrollment
	err := p.db.NewRaw(`SELECT durable_jkt, identity_id, account_id, project_id, issuer_id, subject, root_jti, claims, expires_at
		FROM aauth_enrollments WHERE durable_jkt = ?`, d.durableJKT).Scan(ctx, &e)
	switch {
	case errors.Is(err, sql.ErrNoRows):
		return "", 0, notEnrolled("the durable key is not enrolled")
	case err != nil:
		return "", 0, fmt.Errorf("reading the enrollment: %w", err)
	case !now.Before(e.ExpiresAt):
		return "", 0, notEnrolled("the enrollment has expired")
	}
	// Limited once the key is known to be enrolled: a self-signed naming JWT
	// from a fresh key costs one primary-key read and is refused, and never
	// occupies a limiter slot.
	if ok, wait := p.limits.Allow("refresh:" + e.DurableJKT); !ok {
		return "", 0, rateLimited(wait)
	}
	root, err := p.rootLive(ctx, e.RootJTI)
	if err != nil {
		return "", 0, err
	}

	// Everything the platform token proved, except the token: the issuer row
	// is enabled and still admits the token's claims, and an enabled binding
	// maps the subject to the same active identity (no first contact: a
	// refresh registers nothing).
	var row domain.ExternalIssuer
	err = p.db.NewSelect().Model(&row).Where("id = ? AND account_id = ?", e.IssuerID, e.AccountID).Scan(ctx)
	if errors.Is(err, sql.ErrNoRows) {
		return "", 0, notEnrolled("the enrollment's issuer row is gone")
	}
	if err != nil {
		return "", 0, fmt.Errorf("reading the enrollment's issuer row: %w", err)
	}
	identity, err := p.oauth.ResolveBoundWorkloadAgent(ctx, &row, e.Subject, e.Claims, string(domain.GrantTypeAAuthRefresh))
	if err != nil {
		if failure := refusalOrFailure(err); !isRefusal(failure) {
			return "", 0, failure
		}
		return "", 0, notEnrolled("the binding no longer maps the subject: " + err.Error())
	}
	if identity.ID != e.IdentityID {
		return "", 0, notEnrolled("the binding now maps the subject to another identity")
	}
	// One policy read for this resolve and the issuance's enforcement.
	ctx = service.WithPolicyMemo(ctx)
	policy, err := p.oauth.ResolveWorkloadPolicy(ctx, identity)
	if err != nil {
		return "", 0, err
	}
	if policy == nil || !slices.Contains(policy.AllowedGrantTypes, string(domain.GrantTypeAAuthRefresh)) {
		return "", 0, notEnrolled("the identity's policy does not list aauth_refresh")
	}

	// Single use, spent once the request is authorized (a key that is not
	// enrolled cannot fill the store), before anything is issued.
	//
	// No separators: the key goes to Postgres text, which cannot hold NUL, and
	// bun >= 1.3 rejects NUL where 1.2 silently stripped it. The JKT is a
	// fixed-length RFC 7638 thumbprint, so the join stays unambiguous, and this
	// is byte-identical to what 1.2 stored, so no spent jti is forgotten across
	// the upgrade.
	if err := p.oauth.SpendSingleUse(ctx, "aauth-refresh"+d.durableJKT+d.jti, d.exp); err != nil {
		if errors.Is(err, dpop.ErrReplay) {
			return "", 0, aauth.SigErr(aauth.ErrCodeInvalidJWT, "the naming JWT has already been used")
		}
		return "", 0, fmt.Errorf("spending the naming JWT: %w", err)
	}

	ttl := p.agentTokenTTL(policy)
	if ttl <= minAgentTokenTTL {
		return "", 0, &refusal{code: "denied",
			description: fmt.Sprintf("the identity's credential policy allows tokens of at most %ds; an agent token needs over %ds", ttl, minAgentTokenTTL)}
	}
	ephemeralJKT, err := d.ephemeral.Thumbprint()
	if err != nil {
		return "", 0, err
	}
	sub := p.agentID(identity.ID)
	ps := p.personServer(identity, policy)
	ictx, icancel := aauth.Detached(ctx, 10*time.Second)
	defer icancel()
	issued, issuedRow, err := p.creds.IssueCredential(ictx, service.IssueRequest{
		Identity:          identity,
		IdentityPolicyID:  policy.ID,
		TTL:               ttl,
		GrantType:         domain.GrantTypeAAuthAgent,
		ParentJTI:         e.RootJTI,      // revoking the first token while it lives revokes every refresh
		MissionID:         root.MissionID, // every refresh stays in the enrollment's delegation tree
		DPoPKeyThumbprint: ephemeralJKT,
		AAuthTokenSigner: p.signTracked(ictx, ps, func(jti string, iat, exp time.Time) (string, error) {
			return p.key.sign(p.cfg.Issuer, sub, d.ephemeral, jti, iat, exp, tokenExtras{PS: ps})
		}),
	})
	if err != nil {
		if service.IsIssuanceRefusal(err) {
			return "", 0, &refusal{code: "denied", description: err.Error(), cause: err}
		}
		return "", 0, fmt.Errorf("issuing the refreshed agent token: %w", err)
	}

	if err := p.confirmParent(ctx, issuedRow, "enrollment revoked during refresh", true, func(ctx context.Context) error {
		_, err := p.rootLive(ctx, e.RootJTI)
		return err
	}); err != nil {
		return "", 0, err
	}
	return issued.AccessToken, issued.ExpiresIn, nil
}

// rootLive refuses an enrollment once its first agent token, or any agent
// token refreshed from it, has been revoked, and fails closed on a storage
// error. Any of them, not only the first: a revoke skips an expired token,
// so the first token (which lives minutes) cannot be revoked for most of the
// enrollment's life, but the agent's current token can. Revoking it cuts off
// the durable key; the workload enrolls again with a platform token.
func (p *Server) rootLive(ctx context.Context, rootJTI string) (*domain.IssuedCredential, error) {
	root, err := p.creds.CredentialByJTI(ctx, rootJTI)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, notEnrolled("the enrollment's first agent token is gone")
	} else if err != nil {
		return nil, fmt.Errorf("reading the enrollment's first agent token: %w", err)
	}
	revoked, err := p.db.NewSelect().Table("issued_credentials").
		Where("is_revoked").
		WhereGroup(" AND ", func(q *bun.SelectQuery) *bun.SelectQuery {
			return q.Where("jti = ?", rootJTI).
				WhereOr("parent_jti = ? AND grant_type = ?", rootJTI, string(domain.GrantTypeAAuthAgent))
		}).
		Exists(ctx)
	if err != nil {
		return nil, fmt.Errorf("checking the enrollment's agent tokens: %w", err)
	}
	if revoked {
		return nil, notEnrolled("an agent token of this enrollment was revoked")
	}
	return root, nil
}

// enroll records key's enrollment after a platform-token issuance, when the
// identity's policy lists aauth_refresh. The latest enrollment of a key
// wins: a fresh platform token is the authoritative statement of whose key
// it is. A failure leaves the token valid; the key just cannot refresh.
func (p *Server) enroll(ctx context.Context, jkt string, wa *service.WorkloadAssertion, identity *domain.Identity,
	policy *domain.CredentialPolicy, root *domain.IssuedCredential) {
	if policy == nil || root == nil || !slices.Contains(policy.AllowedGrantTypes, string(domain.GrantTypeAAuthRefresh)) {
		return
	}
	// An enrollment refreshes for enrollment_ttl_seconds, outliving the token
	// it came from. Not from a Workload Authorization Grant, whose draft
	// forbids refresh (draft-carleton-workload-authz-grant §5.2), nor from a
	// token for the row's accepted_audience, the workload's credential on its
	// own platform. The agent comes back with a fresh token instead.
	if wa.WAG || wa.PlatformAudience {
		log.Debug().Str("identity_id", identity.ID).Bool("wag", wa.WAG).Bool("platform_audience", wa.PlatformAudience).
			Msg("aauth: not enrolling a key for refresh from this platform token")
		return
	}
	claims, err := json.Marshal(wa.Claims)
	if err != nil {
		log.Warn().Err(err).Str("identity_id", identity.ID).Msg("aauth: could not record the enrollment; this key cannot refresh")
		return
	}
	now := p.now()
	_, err = p.db.NewRaw(`INSERT INTO aauth_enrollments
		(durable_jkt, identity_id, account_id, project_id, issuer_id, subject, root_jti, claims, enrolled_at, expires_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (durable_jkt) DO UPDATE SET identity_id = EXCLUDED.identity_id, account_id = EXCLUDED.account_id,
			project_id = EXCLUDED.project_id, issuer_id = EXCLUDED.issuer_id, subject = EXCLUDED.subject,
			root_jti = EXCLUDED.root_jti, claims = EXCLUDED.claims, enrolled_at = EXCLUDED.enrolled_at,
			expires_at = EXCLUDED.expires_at`,
		jkt, identity.ID, identity.AccountID, identity.ProjectID, wa.Entry.Row.ID, wa.Subject, root.JTI,
		string(claims), now, now.Add(p.cfg.EnrollmentTTL)).Exec(ctx)
	if err != nil {
		log.Warn().Err(err).Str("identity_id", identity.ID).Msg("aauth: could not record the enrollment; this key cannot refresh")
	}
}
