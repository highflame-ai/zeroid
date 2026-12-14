package handler

import (
	"context"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/highflame-ai/zeroid/domain"
	"github.com/highflame-ai/zeroid/internal/oautherror"
	"github.com/highflame-ai/zeroid/internal/service"
)

// Self-asserted clients are redirected like any other, once the person's
// account has admitted them.
//
// RFC 6749 §4.1.2.1 says report most authorize failures by redirecting to the
// client's registered redirect_uri. There used to be a carve-out here: a
// self-asserted client with a remote https redirect_uri was refused unless
// cimd.allowed_domains named its publisher.
//
// That carve-out inverted the meaning of an empty allow-list. Everywhere else
// empty is the OPEN-ecosystem default — any public https host may publish, and
// an operator sets a list to CLOSE the ecosystem. Here alone, empty was the most
// restrictive setting and adding a list was what unlocked the flow. The effect
// was a deployment where a desktop client worked and a hosted one could not
// reach the consent screen at all.
//
// cimd.allowed_domains is now enforced in one place, document resolution. What
// replaced the carve-out is narrower: before the person's account has admitted
// the client (authorize step 4.5), an automatic error is not redirected to a
// CIMD client's remote https callback. The login hop still goes ahead, because
// it goes to the deployer's own surface, so a hosted client reaches the consent
// screen.
//
// These tests drive failAuthorize, denyAuthorize and redirectToInteractiveLogin
// directly — they touch no service.

const (
	saRedirectURI = "https://app.example.test/callback"
	saLoginURL    = "https://studio.example.test/login"
)

func registeredClient() *domain.OAuthClient {
	return &domain.OAuthClient{
		ClientID:           "registered-client",
		ClientType:         "public",
		IsActive:           true,
		RedirectURIs:       []string{saRedirectURI},
		RegistrationSource: "internal",
	}
}

func cimdClient() *domain.OAuthClient {
	c := registeredClient()
	c.ClientID = "https://attacker.example/cimd.json"
	c.RegistrationSource = domain.RegistrationSourceCIMD

	return c
}

func saRequest() *service.AuthorizeRequest {
	return &service.AuthorizeRequest{
		ClientID:            "c",
		RedirectURI:         saRedirectURI,
		CodeChallenge:       "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
		CodeChallengeMethod: "S256",
		State:               "sa-state",
	}
}

// TestSelfAsserted_ErrorIsRedirectedLikeAnyClient pins the rule that replaced the
// carve-out: once the account has admitted it, provenance does not change the
// §4.1.2.1 response.
func TestSelfAsserted_ErrorIsRedirectedLikeAnyClient(t *testing.T) {
	api := &API{issuer: "https://as.example.test"}
	admitted := httptest.NewRequest(http.MethodGet, "/oauth2/authorize", nil)
	admitted = admitted.WithContext(withCIMDAdmitted(admitted.Context()))

	for name, client := range map[string]*domain.OAuthClient{
		"registered":    registeredClient(),
		"self-asserted": cimdClient(),
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			api.failAuthorize(rec, admitted, saRequest(), client,
				http.StatusUnauthorized, oautherror.InvalidClient, oautherror.AccessDenied, "no credential")

			if rec.Code != http.StatusFound {
				t.Fatalf("want the §4.1.2.1 redirect, got %d", rec.Code)
			}

			loc, err := url.Parse(rec.Header().Get("Location"))
			if err != nil {
				t.Fatalf("Location did not parse: %v", err)
			}

			if loc.Query().Get("error") != oautherror.AccessDenied {
				t.Errorf("error = %q, want access_denied", loc.Query().Get("error"))
			}
		})
	}
}

// TestSelfAsserted_ErrorBeforeAdmissionIsNotRedirected is the open-redirect
// guard. Before sign-in nothing but the deployment list has vetted a CIMD
// client's remote callback, so the error is answered here.
func TestSelfAsserted_ErrorBeforeAdmissionIsNotRedirected(t *testing.T) {
	api := &API{issuer: "https://as.example.test"}
	get := httptest.NewRequest(http.MethodGet, "/oauth2/authorize", nil)

	rec := httptest.NewRecorder()
	api.failAuthorize(rec, get, saRequest(), cimdClient(),
		http.StatusUnauthorized, oautherror.InvalidClient, oautherror.AccessDenied, "no credential")

	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want the JSON 401", rec.Code)
	}
	if loc := rec.Header().Get("Location"); loc != "" {
		t.Fatalf("Location = %q, want none before admission", loc)
	}
	if !strings.Contains(rec.Body.String(), oautherror.InvalidClient) {
		t.Errorf("body = %s, want the JSON error code", rec.Body.String())
	}

	// A registered client in the same position is still redirected.
	rec = httptest.NewRecorder()
	api.failAuthorize(rec, get, saRequest(), registeredClient(),
		http.StatusUnauthorized, oautherror.InvalidClient, oautherror.AccessDenied, "no credential")
	if rec.Code != http.StatusFound {
		t.Fatalf("registered client: status = %d, want 302", rec.Code)
	}
}

// TestSelfAsserted_LocalCallbackIsRedirectedBeforeAdmission keeps the native and
// MCP client shape working: a loopback or private-use callback delivers to the
// person's own device, so it is not held.
func TestSelfAsserted_LocalCallbackIsRedirectedBeforeAdmission(t *testing.T) {
	api := &API{issuer: "https://as.example.test"}
	get := httptest.NewRequest(http.MethodGet, "/oauth2/authorize", nil)

	for _, ru := range []string{"http://127.0.0.1:9000/cb", "com.example.app:/oauth/cb"} {
		t.Run(ru, func(t *testing.T) {
			client := cimdClient()
			client.RedirectURIs = []string{ru}
			req := saRequest()
			req.RedirectURI = ru

			rec := httptest.NewRecorder()
			api.failAuthorize(rec, get, req, client,
				http.StatusUnauthorized, oautherror.InvalidClient, oautherror.AccessDenied, "no credential")

			if rec.Code != http.StatusFound {
				t.Fatalf("status = %d, want 302 to the local callback", rec.Code)
			}
		})
	}
}

// TestSelfAsserted_PostErrorStaysJSON: POST never redirected an error, and the
// admission hold does not change that.
func TestSelfAsserted_PostErrorStaysJSON(t *testing.T) {
	api := &API{issuer: "https://as.example.test"}
	post := httptest.NewRequest(http.MethodPost, "/oauth2/authorize", nil)
	post = post.WithContext(withCIMDAdmitted(context.Background()))

	rec := httptest.NewRecorder()
	api.failAuthorize(rec, post, saRequest(), cimdClient(),
		http.StatusUnauthorized, oautherror.InvalidClient, oautherror.AccessDenied, "no credential")
	if rec.Code != http.StatusUnauthorized {
		t.Fatalf("status = %d, want 401", rec.Code)
	}
}

// TestSelfAsserted_DenialIsRedirected: a denial the person chose on a consent
// screen is not an automatic error, so the hold does not apply to it.
func TestSelfAsserted_DenialIsRedirected(t *testing.T) {
	api := &API{issuer: "https://as.example.test"}

	rec := httptest.NewRecorder()
	api.denyAuthorize(rec, saRequest(), cimdClient())
	if rec.Code != http.StatusFound {
		t.Fatalf("status = %d, want 302", rec.Code)
	}
	loc, err := url.Parse(rec.Header().Get("Location"))
	if err != nil || loc.Query().Get("error") != oautherror.AccessDenied {
		t.Fatalf("Location = %q, want error=access_denied", rec.Header().Get("Location"))
	}
}

// TestSelfAsserted_InteractiveLoginIsOffered is the half that mattered in
// practice. Refusing the login hop meant a hosted client never reached the
// consent screen, and failed with "interactive authentication required but
// unavailable" — an error naming the login surface rather than the allow-list
// that actually refused it.
func TestSelfAsserted_InteractiveLoginIsOffered(t *testing.T) {
	api := &API{
		issuer:              "https://as.example.test",
		interactiveLoginURL: func(*service.AuthorizeRequest) string { return saLoginURL },
	}
	get := httptest.NewRequest(http.MethodGet, "/oauth2/authorize", nil)

	for name, client := range map[string]*domain.OAuthClient{
		"registered":    registeredClient(),
		"self-asserted": cimdClient(),
	} {
		t.Run(name, func(t *testing.T) {
			rec := httptest.NewRecorder()
			if !api.redirectToInteractiveLogin(rec, get, saRequest(), client, "test") {
				t.Fatal("the login hop must be offered regardless of provenance")
			}

			loc := rec.Header().Get("Location")
			if loc == "" || !strings.HasPrefix(loc, saLoginURL) {
				t.Fatalf("Location = %q, want the configured login URL", loc)
			}
		})
	}
}

// TestRefusesRedirectTo_NilClient keeps the one refusal that survives. Both
// callers check it themselves, but a security predicate that answers "go ahead"
// where there is no client to reason about is the wrong default to leave for a
// third caller.
func TestRefusesRedirectTo_NilClient(t *testing.T) {
	api := &API{issuer: "https://as.example.test"}

	if !api.refusesRedirectTo(nil, saRedirectURI) {
		t.Fatal("a nil client must refuse")
	}

	if api.refusesRedirectTo(cimdClient(), saRedirectURI) {
		t.Fatal("a self-asserted client with a remote https redirect must not refuse any more")
	}
}
