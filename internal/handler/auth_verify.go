package handler

import (
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/lestrrat-go/jwx/v4/jwt"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/middleware"
	"github.com/highflame-ai/zeroid/internal/oautherror"
)

func (a *API) registerAuthVerifyRoute(router chi.Router) {
	router.Get("/oauth2/token/verify", a.authVerifyHandler)
}

// forwardedRequest returns the method and URL of the request a forward-auth
// call is about, or false when the proxy did not send them.
func forwardedRequest(r *http.Request) (method, target string, ok bool) {
	method, uri := r.Header.Get("X-Forwarded-Method"), r.Header.Get("X-Forwarded-Uri")
	self, err := url.Parse(middleware.EffectiveRequestURL(r.Context()))
	if method == "" || !strings.HasPrefix(uri, "/") || err != nil || self.Host == "" {
		return "", "", false
	}
	return method, self.Scheme + "://" + self.Host + uri, true
}

// namedResources returns the resources the proxy says its upstream is, from the
// verify URL it calls. Caddy passes the client's own query on when its `uri` has
// none, so a query that is only the client's names nothing.
func namedResources(r *http.Request) []string {
	if _, clientQuery, _ := strings.Cut(r.Header.Get("X-Forwarded-Uri"), "?"); clientQuery == r.URL.RawQuery {
		return nil
	}
	return r.URL.Query()["resource"]
}

// tokenHasPrincipalType reports whether a token carries the principal_type
// claim, which only rfc8693-profile tokens do. Called only after Introspect
// has verified the token's signature and that it is active, so reading its
// claims without re-verifying is safe.
func tokenHasPrincipalType(token string) bool {
	parsed, err := jwt.ParseInsecure([]byte(token))
	if err != nil {
		return false
	}
	_, err = jwt.Get[string](parsed, "principal_type")
	return err == nil
}

// authVerifyHandler is a forward-auth endpoint for reverse proxies.
//
// Reverse proxies (nginx auth_request, Caddy forward_auth, Traefik forwardAuth)
// validate requests by calling an auth endpoint and inspecting the response
// code. On 2xx they copy specified response headers into the proxied request;
// on 4xx they reject the request.
//
// This endpoint bridges that pattern to ZeroID:
//
//  1. Reads the Bearer or DPoP access token from the Authorization header.
//  2. Introspects it (signature + revocation check).
//  3. Refuses an assertion issued for a third party (exchange-only resource).
//  4. Refuses a token bound to another resource. The proxy names its upstream
//     in the verify URL, as ?resource=<id>, repeated for more than one.
//  5. Checks a DPoP-bound token's proof against the original request, whose
//     method and path the proxy sends in X-Forwarded-Method and
//     X-Forwarded-Uri, overwriting any the client sent. The scheme and host
//     follow server.forwarded_headers, as for every other proof.
//  6. On success: returns 200 with identity claims as response headers.
//  7. On failure: returns 401.
//
// Proxy config snippets:
//
//	# nginx
//	location / {
//	  auth_request      /_verify;
//	  auth_request_set  $forwarded_user $upstream_http_x_forwarded_user;
//	  proxy_set_header  X-Forwarded-User $forwarded_user;
//	}
//	location = /_verify {
//	  internal;
//	  proxy_pass               http://zeroid:8899/oauth2/token/verify;
//	  proxy_pass_request_body  off;
//	  proxy_set_header         Content-Length "";
//	  proxy_set_header         Host $http_host;
//	  proxy_set_header         X-Forwarded-Proto $scheme;
//	  proxy_set_header         X-Forwarded-Method $request_method;
//	  proxy_set_header         X-Forwarded-Uri $request_uri;
//	}
//
//	# Caddy (sets X-Forwarded-Method and X-Forwarded-Uri itself, as Traefik does)
//	forward_auth zeroid:8899 {
//	  uri /oauth2/token/verify
//	  copy_headers X-Forwarded-User X-Zeroid-Subject X-Zeroid-Principal-Type X-Zeroid-Actor X-Zeroid-Identity-Type X-Zeroid-Trust-Level X-Zeroid-Account-ID X-Zeroid-Project-ID
//	}
//
// Upstreams should authorize on X-Zeroid-Subject and X-Zeroid-Actor (RFC 8693
// §4.1): the person behind a call is the subject when X-Zeroid-Principal-Type
// is "user"; the agent is the actor.
func (a *API) authVerifyHandler(w http.ResponseWriter, r *http.Request) {
	prm := a.prmURL()

	authHeader := r.Header.Get("Authorization")
	if authHeader == "" {
		// RFC 6750 §3.1 — "missing_token" is not in the standard enum,
		// but pre-PR usage shipped this string; preserved for client
		// compatibility. The RFC 9728 §5.1 breadcrumb is the additive
		// improvement.
		w.Header().Set("WWW-Authenticate", middleware.WWWAuthenticate("missing_token", "", prm))
		http.Error(w, `{"error":"missing_token"}`, http.StatusUnauthorized)
		return
	}

	// RFC 9110 §11.1: the scheme is case-insensitive. RFC 9449 §7.1: a
	// DPoP-bound access token is presented under the DPoP scheme, not
	// Bearer. Forward-auth is the resource server for every proxied
	// upstream, so it must read the scheme its own clients are told to send.
	token, scheme, ok := middleware.ExtractAuthToken(authHeader, middleware.SchemeBearer, middleware.SchemeDPoP)
	if !ok || token == "" {
		w.Header().Set("WWW-Authenticate", middleware.WWWAuthenticate(oautherror.InvalidRequest, "", prm))
		http.Error(w, `{"error":"invalid_authorization_header"}`, http.StatusUnauthorized)
		return
	}

	// RFC 9449 §7.1: the DPoP scheme asserts a proof accompanies the token.
	// Refuse the request when it does not, so the scheme can never present a
	// token under weaker terms than Bearer. CheckTokenBinding verifies the
	// proof after introspection.
	if scheme == middleware.SchemeDPoP && r.Header.Get("DPoP") == "" {
		w.Header().Set("WWW-Authenticate", middleware.WWWAuthenticate(oautherror.InvalidRequest, "DPoP scheme requires a DPoP proof header", prm))
		http.Error(w, `{"error":"invalid_request","error_description":"DPoP scheme requires a DPoP proof header"}`, http.StatusUnauthorized)
		return
	}

	claims, err := a.oauthSvc.Introspect(r.Context(), token)
	if err != nil {
		log.Error().Err(err).Msg("auth/verify: introspect error")
		http.Error(w, fmt.Sprintf(`{"error":%q}`, oautherror.ServerError), http.StatusInternalServerError)
		return
	}

	refuse := func(challenge func(code, desc, metadataURL string) string, code, desc string) {
		w.Header().Set("WWW-Authenticate", challenge(code, desc, prm))
		http.Error(w, fmt.Sprintf(`{"error":%q}`, code), http.StatusUnauthorized)
	}
	active, _ := claims["active"].(bool)
	if !active {
		refuse(middleware.WWWAuthenticate, oautherror.InvalidToken, "")
		return
	}

	if claims[domain.ClaimExchangeOnly] != nil {
		refuse(middleware.WWWAuthenticate, oautherror.InvalidToken, "the token is not an access token")
		return
	}

	// `aud` names every binding, RFC 8707 or other, and is the issuer when there
	// is none. This only narrows: a match is no proof the token was minted for
	// the upstream (see bindResourceOnIssue), as an unbound token passes too.
	// The issuer beside another audience counts for nothing: that audience
	// holds the token as well.
	aud, _ := claims["aud"].([]string)
	named := namedResources(r)
	if !middleware.OnlyForIssuer(aud, a.issuer) &&
		!slices.ContainsFunc(aud, func(id string) bool { return id != a.issuer && slices.Contains(named, id) }) {
		refuse(middleware.WWWAuthenticate, oautherror.InvalidToken, "the token is bound to another resource")
		return
	}

	presented := middleware.TokenPresentation{Token: token, Scheme: scheme, Proofs: r.Header.Values("DPoP"), Cnf: claims["cnf"]}
	if presented.Cnf != nil && scheme == middleware.SchemeDPoP {
		// The proof is for the client's request, not this call.
		var known bool
		if presented.Method, presented.URL, known = forwardedRequest(r); !known {
			// Logged because only the proxy's operator can fix it.
			const desc = "the proxy must send X-Forwarded-Method and X-Forwarded-Uri to verify a DPoP-bound token"
			log.Warn().Msg("auth/verify: " + desc)
			refuse(middleware.DPoPChallenge(a.dpopVerifier), oautherror.InvalidDPoPProof, desc)
			return
		}
	}
	refused, err := middleware.CheckTokenBinding(r.Context(), a.dpopVerifier, presented)
	if err != nil {
		log.Error().Err(err).Msg("auth/verify: DPoP proof could not be checked")
		http.Error(w, fmt.Sprintf(`{"error":%q}`, oautherror.ServerError), http.StatusInternalServerError)
		return
	}
	if refused != nil {
		refuse(middleware.DPoPChallenge(a.dpopVerifier), refused.Code, refused.Description)
		return
	}

	headerMap := map[string]string{
		"sub":           "X-Forwarded-User",
		"identity_type": "X-Zeroid-Identity-Type",
		"trust_level":   "X-Zeroid-Trust-Level",
		"account_id":    "X-Zeroid-Account-ID",
		"project_id":    "X-Zeroid-Project-ID",
		"external_id":   "X-Zeroid-External-ID",
	}
	for claim, header := range headerMap {
		if v, _ := claims[claim].(string); v != "" {
			w.Header().Set(header, v)
		}
	}

	// act is a nested object {"sub": "..."} — extract act.sub separately.
	act, _ := claims["act"].(map[string]any)
	if act != nil {
		if v, _ := act["sub"].(string); v != "" {
			w.Header().Set("X-Zeroid-Act-Sub", v)
		}
	}

	// The RFC 8693 reading, for upstreams that do not parse claims (#228).
	// X-Zeroid-Subject is the principal (X-Forwarded-User keeps meaning sub);
	// X-Zeroid-Principal-Type says whether that is a person or a workload;
	// X-Zeroid-Actor is the party presenting the token. Under the rfc8693
	// profile — recognised by the token's own principal_type claim, which
	// legacy tokens never carry — an exchanged token's actor is act.sub and
	// its identity attributes are inside act, so those headers are read from
	// there too, or they would go missing. A legacy token's act names a
	// delegator or a key's creator, so its actor is sub.
	// The subject is the recorded principal when there is one, so it always
	// agrees with X-Zeroid-Principal-Type. Under rfc8693 that is sub; under
	// legacy an exchanged token's sub is the actor, and reporting it beside a
	// principal type of user would name the agent as the person.
	sub, _ := claims["sub"].(string)
	subject := sub
	if v, _ := claims["principal_sub"].(string); v != "" {
		subject = v
	}
	if subject != "" {
		w.Header().Set("X-Zeroid-Subject", subject)
	}
	if pt, _ := claims["principal_type"].(string); pt != "" {
		w.Header().Set("X-Zeroid-Principal-Type", pt)
	}
	actor := sub
	if tokenHasPrincipalType(token) && act != nil {
		if v, _ := act["sub"].(string); v != "" {
			actor = v
		}
		for claim, header := range map[string]string{
			"identity_type": "X-Zeroid-Identity-Type",
			"trust_level":   "X-Zeroid-Trust-Level",
			"external_id":   "X-Zeroid-External-ID",
		} {
			if v, _ := act[claim].(string); v != "" {
				w.Header().Set(header, v)
			}
		}
	}
	if actor != "" {
		w.Header().Set("X-Zeroid-Actor", actor)
	}

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(`{"active":true}`))
}
