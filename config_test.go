package zeroid

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/rs/zerolog"
	"github.com/rs/zerolog/log"

	"github.com/highflame-ai/zeroid/domain"
)

// TestValidateWIMSEDomain pins the SPIFFE §2.2 / RFC 1123 rules. The error
// substring assertions exist because operators read these messages — if the
// wording drifts we want the test to flag it, not just the missing reject.
// TestValidateIssuer pins RFC 8414 §2 shape constraints on Token.Issuer.
// The function is load-bearing: a malformed issuer produces silent client
// failures everywhere (discovery, JWT verification, endpoint URLs).
// Substring assertions match the test-style precedent from
// TestValidateWIMSEDomain — operators read these messages, so we pin the
// actionable substring rather than the exact text.
//
// Coverage: valid shapes (https + http for local dev, paths), and every
// rejection branch of validateIssuer (empty, trailing slash, parse failure,
// non-http(s) scheme, missing host, user-info, query, fragment).
// The user-info branch is the security-relevant case added in PR-167 —
// rejecting issuer URLs with embedded credentials prevents leaking them
// into the JWT iss claim and every published URI.
func TestValidateIssuer(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr string // substring; "" means success
	}{
		// Valid shapes.
		{"https_bare_host", "https://auth.example.com", ""},
		{"https_with_path", "https://auth.example.com/v1/auth", ""},
		{"http_localhost_for_dev", "http://localhost:8899", ""},
		{"https_with_port", "https://auth.example.com:8443", ""},

		// Empty / trailing-slash.
		{"empty", "", "required"},
		{"trailing_slash", "https://auth.example.com/", "must not have a trailing slash"},
		{"trailing_slash_with_path", "https://auth.example.com/v1/", "must not have a trailing slash"},

		// Scheme.
		{"ftp_scheme", "ftp://auth.example.com", "must use http or https scheme"},
		{"missing_scheme", "auth.example.com", "must use http or https scheme"},
		{"schemeless_double_slash", "//auth.example.com", "must use http or https scheme"},

		// Host. "https://" would naturally trip the trailing-slash check
		// first, so use the opaque-URL shape that parses cleanly but
		// leaves Host empty.
		{"no_host_opaque", "https:foo", "must have a host"},

		// User-info (the security-relevant check added in PR-167).
		{"userinfo_with_password", "https://user:pass@auth.example.com", "must not contain user-info"},
		{"userinfo_user_only", "https://user@auth.example.com", "must not contain user-info"},

		// Query / fragment.
		{"with_query", "https://auth.example.com?foo=bar", "must not contain query parameters"},
		{"with_fragment", "https://auth.example.com#section", "must not contain a fragment"},

		// Parse-failure paths. url.Parse is permissive in Go — most "bad"
		// inputs parse cleanly as relative URLs and then fail downstream
		// checks (scheme, host). A control character in the URL is one of
		// the few inputs that produces a hard parse error.
		{"ctl_char_fails_parse", "https://auth.example.com\x00", "must be a valid URL"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateIssuer(tc.input)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected ok, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q must mention %q so operators can act on it", err.Error(), tc.wantErr)
			}
		})
	}
}

// writeTestKeys creates throwaway private/public key files so Validate()'s
// os.Stat checks pass. The contents don't matter — Validate only stats them.
func writeTestKeys(t *testing.T) (priv, pub string) {
	t.Helper()
	dir := t.TempDir()
	priv = filepath.Join(dir, "private.pem")
	pub = filepath.Join(dir, "public.pem")
	for _, p := range []string{priv, pub} {
		if err := os.WriteFile(p, []byte("test-key"), 0o600); err != nil {
			t.Fatalf("writing test key %s: %v", p, err)
		}
	}
	return priv, pub
}

// baseValidConfig returns a Config that passes Validate() in development.
// Tests mutate one field to exercise a single rejection branch.
func baseValidConfig(t *testing.T) Config {
	t.Helper()
	priv, pub := writeTestKeys(t)
	return Config{
		Server: ServerConfig{Port: "8899", Env: "development"},
		Database: DatabaseConfig{
			URL:          "postgres://u@localhost:5432/db",
			MaxOpenConns: 25,
			MaxIdleConns: 5,
		},
		Keys:        KeysConfig{PrivateKeyPath: priv, PublicKeyPath: pub},
		Token:       TokenConfig{Issuer: "https://auth.example.com"},
		WIMSEDomain: "example.com",
		Attestation: AttestationConfig{AllowUnsafeDevStub: true},
	}
}

// TestLoadEnvVarsBadTypedValues pins finding #1: a typo'd typed env var must
// fail loudly at startup, not silently retain the default. Before the fix the
// parse error was swallowed and ZEROID_ALLOW_UNSAFE_DEV_STUB=flase left the
// accept-any attestation stub ON.
func TestLoadEnvVarsBadTypedValues(t *testing.T) {
	cases := []struct {
		name    string
		envVar  string
		value   string
		wantErr string
	}{
		{"bad_bool_dev_stub", "ZEROID_ALLOW_UNSAFE_DEV_STUB", "flase", "not a valid bool"},
		{"bad_bool_trust_fwd", "ZEROID_TRUST_FORWARDED_HEADERS", "yepp", "not a valid bool"},
		{"bad_bool_backchannel", "ZEROID_BACKCHANNEL_ALLOW_PRIVATE_ENDPOINTS", "maybe", "not a valid bool"},
		{"bad_bool_private_issuer", "ZEROID_ATTESTATION_ALLOW_PRIVATE_ISSUER_ENDPOINTS", "nah", "not a valid bool"},
		{"bad_bool_unauth_inspect", "ZEROID_ALLOW_UNAUTHENTICATED_TOKEN_INSPECTION", "nope", "not a valid bool"},
		{"bad_int_ttl", "ZEROID_TOKEN_TTL_SECONDS", "soon", "not a valid integer"},
		{"bad_float_sampling", "OTEL_TRACES_SAMPLER_ARG", "lots", "not a valid float"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv(tc.envVar, tc.value)
			_, err := LoadConfig("")
			if err == nil {
				t.Fatalf("expected LoadConfig to fail on %s=%q, got nil", tc.envVar, tc.value)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q must mention %q so operators can act on it", err.Error(), tc.wantErr)
			}
		})
	}
}

// TestLoadEnvVarsGoodTypedValues confirms the corrected parser still accepts
// valid values and that the new env mappings actually reach the struct.
func TestLoadEnvVarsGoodTypedValues(t *testing.T) {
	t.Setenv("ZEROID_TRUST_FORWARDED_HEADERS", "true")
	t.Setenv("ZEROID_BACKCHANNEL_ALLOW_PRIVATE_ENDPOINTS", "true")
	t.Setenv("ZEROID_ATTESTATION_ALLOW_PRIVATE_ISSUER_ENDPOINTS", "true")
	t.Setenv("ZEROID_HMAC_SECRET", "this-is-a-sufficiently-long-secret-key")
	t.Setenv("ZEROID_ALLOW_UNSAFE_DEV_STUB", "false")
	t.Setenv("ZEROID_ALLOW_UNAUTHENTICATED_TOKEN_INSPECTION", "false")

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig with valid env vars failed: %v", err)
	}
	if cfg.Token.AllowUnauthenticatedTokenInspection {
		t.Error("ZEROID_ALLOW_UNAUTHENTICATED_TOKEN_INSPECTION=false did not reach token config")
	}
	if !cfg.Server.TrustForwardedHeaders {
		t.Error("ZEROID_TRUST_FORWARDED_HEADERS=true did not reach server.trust_forwarded_headers")
	}
	if !cfg.Backchannel.AllowPrivateNotificationEndpoints {
		t.Error("ZEROID_BACKCHANNEL_ALLOW_PRIVATE_ENDPOINTS=true did not reach backchannel")
	}
	if !cfg.Attestation.AllowPrivateIssuerEndpoints {
		t.Error("ZEROID_ATTESTATION_ALLOW_PRIVATE_ISSUER_ENDPOINTS=true did not reach attestation")
	}
	if cfg.Token.HMACSecret != "this-is-a-sufficiently-long-secret-key" {
		t.Errorf("ZEROID_HMAC_SECRET did not reach token.hmac_secret, got %q", cfg.Token.HMACSecret)
	}
	if cfg.Attestation.AllowUnsafeDevStub {
		t.Error("ZEROID_ALLOW_UNSAFE_DEV_STUB=false did not turn off the dev stub")
	}
}

// TestRejectRemovedTelemetryKeys pins finding #6: stale telemetry.endpoint /
// telemetry.insecure keys must fail loudly rather than be silently dropped.
func TestRejectRemovedTelemetryKeys(t *testing.T) {
	cases := []struct {
		name    string
		yaml    string
		wantErr string
	}{
		{"endpoint", "telemetry:\n  endpoint: \"localhost:4317\"\n", "telemetry.endpoint has been removed"},
		{"insecure", "telemetry:\n  insecure: true\n", "telemetry.insecure has been removed"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			path := filepath.Join(dir, "zeroid.yaml")
			if err := os.WriteFile(path, []byte(tc.yaml), 0o600); err != nil {
				t.Fatalf("writing test yaml: %v", err)
			}
			_, err := LoadConfig(path)
			if err == nil {
				t.Fatalf("expected LoadConfig to reject %s, got nil", tc.name)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q must mention %q", err.Error(), tc.wantErr)
			}
		})
	}
}

// TestValidateProductionGate pins findings #2 and #3: the production gate on
// server.env rejects the unsafe dev stub and the unchanged default
// issuer / wimse_domain, while dev leaves all three alone.
func TestValidateProductionGate(t *testing.T) {
	t.Run("dev_allows_stub", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Server.Env = "development"
		cfg.Attestation.AllowUnsafeDevStub = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("dev config must pass with stub on: %v", err)
		}
	})

	t.Run("production_rejects_unsafe_stub", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Server.Env = "production"
		cfg.Attestation.AllowUnsafeDevStub = true
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "allow_unsafe_dev_stub must be false in production") {
			t.Fatalf("production + unsafe stub must be rejected, got: %v", err)
		}
	})

	t.Run("production_case_insensitive", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Server.Env = "Production"
		cfg.Attestation.AllowUnsafeDevStub = true
		if err := cfg.Validate(); err == nil {
			t.Fatal("\"Production\" must still trip the production gate")
		}
	})

	t.Run("production_passes_with_valid_config", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Server.Env = "production"
		cfg.Attestation.AllowUnsafeDevStub = false
		if err := cfg.Validate(); err != nil {
			t.Fatalf("production with valid config must pass: %v", err)
		}
	})

	t.Run("production_rejects_unauthenticated_inspection", func(t *testing.T) {
		// RFC 7662 §2.1 / RFC 7009 §2.1: production must not serve an
		// unauthenticated introspection/revocation surface.
		cfg := baseValidConfig(t)
		cfg.Server.Env = "production"
		cfg.Attestation.AllowUnsafeDevStub = false
		cfg.Token.Issuer = "https://auth.acme.example"
		cfg.WIMSEDomain = "acme.example"
		cfg.Token.AllowUnauthenticatedTokenInspection = true
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "allow_unauthenticated_token_inspection must be false in production") {
			t.Fatalf("production + unauthenticated token inspection must be rejected, got: %v", err)
		}
	})

	t.Run("dev_allows_unauthenticated_inspection", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Server.Env = "development"
		cfg.Token.AllowUnauthenticatedTokenInspection = true
		if err := cfg.Validate(); err != nil {
			t.Fatalf("dev must allow unauthenticated token inspection: %v", err)
		}
	})
}

// TestValidateHMACSecret pins finding #4: hmac_secret is optional, but when
// set must be at least 32 bytes.
func TestValidateHMACSecret(t *testing.T) {
	t.Run("empty_ok", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.HMACSecret = ""
		if err := cfg.Validate(); err != nil {
			t.Fatalf("empty hmac_secret must be allowed: %v", err)
		}
	})
	t.Run("short_rejected", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.HMACSecret = "too-short"
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "hmac_secret must be at least 32 bytes") {
			t.Fatalf("short hmac_secret must be rejected, got: %v", err)
		}
	})
	t.Run("long_enough_ok", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.HMACSecret = strings.Repeat("a", 32)
		if err := cfg.Validate(); err != nil {
			t.Fatalf("32-byte hmac_secret must be allowed: %v", err)
		}
	})
	t.Run("bad_jwk_rejected", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.HMACSecret = `{"kty":"oct","k":"dG9vLXNob3J0"}`
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "token.hmac_secret") {
			t.Fatalf("a short JWK must be rejected, got: %v", err)
		}
	})
}

func TestValidateWIMSEDomain(t *testing.T) {
	cases := []struct {
		name    string
		input   string
		wantErr string // substring; "" means success
	}{
		// Valid shapes.
		{"single_label", "highflame", ""},
		{"two_labels", "highflame.ai", ""},
		{"three_labels", "auth.highflame.ai", ""},
		{"with_digits", "auth1.example2.org", ""},
		{"with_internal_hyphen", "my-org.example.com", ""},

		// Issue's three explicit failure modes.
		{"empty", "", "required"},
		{"spiffe_prefix", "spiffe://highflame.ai", "drop the spiffe:// prefix"},
		{"uppercase", "Highflame.ai", "lowercase only"},

		// RFC 1123 edge cases.
		{"contains_space", "highflame ai", "lowercase only"},
		{"contains_underscore", "highflame_ai", "lowercase only"},
		{"contains_at", "user@highflame.ai", "lowercase only"},
		{"leading_dot", ".highflame.ai", "empty label"},
		{"trailing_dot", "highflame.ai.", "empty label"},
		{"double_dot", "highflame..ai", "empty label"},
		{"leading_hyphen", "-highflame.ai", "must not start or end with a hyphen"},
		{"trailing_hyphen", "highflame-.ai", "must not start or end with a hyphen"},
		{"label_too_long", strings.Repeat("a", 64) + ".ai", "exceeds 63 characters"},
		{"total_too_long", strings.Repeat("a.", 130) + "ai", "at most 253 characters"},
		// Non-ASCII rune — confirms the rune-aware loop reports the actual
		// character, not just its leading UTF-8 byte.
		{"non_ascii_rune", "café.example.com", `'é'`},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := validateWIMSEDomain(tc.input)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("expected ok, got error: %v", err)
				}
				return
			}
			if err == nil {
				t.Fatalf("expected error containing %q, got nil", tc.wantErr)
			}
			if !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("error %q must mention %q so operators can act on it", err.Error(), tc.wantErr)
			}
		})
	}
}

// The client_auth knobs must actually reach the config. They were documented in
// zeroid.yaml with `# Env:` lines before they existed in envMapping, so both
// resolved to their zero values however they were set — a security lever that
// failed silently in BOTH directions: an operator pinning it false in prod got
// no confirmation, and one setting it true in dev got a non-working localhost
// jwks_uri with no error.
//
// Note this needs the type-suffix entries as well as the envMapping rows.
// Without the bool suffix the value lands as the string "false", which is
// truthy-shaped and mis-unmarshals; asserting the resolved TYPED field is what
// makes that visible.
func TestLoadEnvVarsClientAuth(t *testing.T) {
	t.Setenv("ZEROID_CLIENT_AUTH_ALLOW_PRIVATE_JWKS_ENDPOINTS", "true")
	t.Setenv("ZEROID_CLIENT_AUTH_JWKS_CACHE_SIZE", "64")
	t.Setenv("ZEROID_CLIENT_AUTH_BCRYPT_CLIENT_SECRETS", "true")

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if !cfg.ClientAuth.AllowPrivateJWKSEndpoints {
		t.Error("ZEROID_CLIENT_AUTH_ALLOW_PRIVATE_JWKS_ENDPOINTS=true did not reach client_auth")
	}
	if cfg.ClientAuth.JWKSCacheSize != 64 {
		t.Errorf("ZEROID_CLIENT_AUTH_JWKS_CACHE_SIZE=64 did not reach client_auth, got %d", cfg.ClientAuth.JWKSCacheSize)
	}
	if !cfg.ClientAuth.BcryptClientSecrets {
		t.Error("ZEROID_CLIENT_AUTH_BCRYPT_CLIENT_SECRETS=true did not reach client_auth")
	}
}

// Production-safe defaults: both zero values must survive a bare load.
func TestClientAuthDefaultsAreProductionSafe(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if cfg.ClientAuth.AllowPrivateJWKSEndpoints {
		t.Error("allow_private_jwks_endpoints must default to false — it governs an outbound fetch of attacker-supplied URLs")
	}
	if cfg.ClientAuth.JWKSCacheSize != 0 {
		t.Errorf("jwks_cache_size must default to 0 (meaning the built-in cap), got %d", cfg.ClientAuth.JWKSCacheSize)
	}
	if cfg.ClientAuth.BcryptClientSecrets {
		t.Error("bcrypt_client_secrets must default to false: client secrets are stored as SHA-256 unless a deployment opts back into bcrypt")
	}
}

// CIBA approver settings: defaults keep standalone deployments unchanged, and
// both env vars reach the typed fields.
func TestBackchannelApproverConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if cfg.Backchannel.RequireApproverIdentity {
			t.Error("backchannel.require_approver_identity must default to false")
		}
		if cfg.Backchannel.EnforceHints != "off" {
			t.Errorf("backchannel.enforce_hints must default to off, got %q", cfg.Backchannel.EnforceHints)
		}
		if cfg.Backchannel.ResolvedRetention != "720h" {
			t.Errorf("backchannel.resolved_retention must default to 720h, got %q", cfg.Backchannel.ResolvedRetention)
		}
		if cfg.Backchannel.AllowUnauthenticatedPublicClients {
			t.Error("backchannel.allow_unauthenticated_public_clients must default to false")
		}
	})

	t.Run("env", func(t *testing.T) {
		t.Setenv("ZEROID_BACKCHANNEL_REQUIRE_APPROVER_IDENTITY", "true")
		t.Setenv("ZEROID_BACKCHANNEL_ENFORCE_HINTS", "shadow")
		t.Setenv("ZEROID_BACKCHANNEL_RESOLVED_RETENTION", "48h")
		t.Setenv("ZEROID_BACKCHANNEL_ALLOW_UNAUTHENTICATED_PUBLIC_CLIENTS", "true")
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if !cfg.Backchannel.RequireApproverIdentity {
			t.Error("ZEROID_BACKCHANNEL_REQUIRE_APPROVER_IDENTITY=true did not reach backchannel")
		}
		if cfg.Backchannel.ResolvedRetention != "48h" {
			t.Errorf("ZEROID_BACKCHANNEL_RESOLVED_RETENTION=48h did not reach backchannel, got %q", cfg.Backchannel.ResolvedRetention)
		}
		if cfg.Backchannel.EnforceHints != "shadow" {
			t.Errorf("ZEROID_BACKCHANNEL_ENFORCE_HINTS=shadow did not reach backchannel, got %q", cfg.Backchannel.EnforceHints)
		}
		if !cfg.Backchannel.AllowUnauthenticatedPublicClients {
			t.Error("ZEROID_BACKCHANNEL_ALLOW_UNAUTHENTICATED_PUBLIC_CLIENTS=true did not reach backchannel")
		}
	})

	t.Run("bad_bool", func(t *testing.T) {
		t.Setenv("ZEROID_BACKCHANNEL_REQUIRE_APPROVER_IDENTITY", "maybe")
		if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), "not a valid bool") {
			t.Fatalf("expected a bool parse error, got %v", err)
		}
	})

	t.Run("validate_resolved_retention", func(t *testing.T) {
		for _, v := range []string{"", "0s", "720h"} {
			cfg := baseValidConfig(t)
			cfg.Backchannel.ResolvedRetention = v
			if err := cfg.Validate(); err != nil {
				t.Errorf("resolved_retention=%q must validate, got %v", v, err)
			}
		}
		for _, v := range []string{"30d", "-1h"} {
			cfg := baseValidConfig(t)
			cfg.Backchannel.ResolvedRetention = v
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "backchannel.resolved_retention") {
				t.Errorf("resolved_retention=%q must be rejected naming the key, got %v", v, err)
			}
		}
	})

	t.Run("validate_enforce_hints", func(t *testing.T) {
		for _, mode := range []string{"", "off", "shadow", "on"} {
			cfg := baseValidConfig(t)
			cfg.Backchannel.EnforceHints = mode
			cfg.Backchannel.RequireApproverIdentity = true
			if err := cfg.Validate(); err != nil {
				t.Errorf("enforce_hints=%q must validate, got %v", mode, err)
			}
		}
		for _, mode := range []string{"", "off"} {
			cfg := baseValidConfig(t)
			cfg.Backchannel.EnforceHints = mode
			if err := cfg.Validate(); err != nil {
				t.Errorf("enforce_hints=%q without require_approver_identity must validate, got %v", mode, err)
			}
		}
		cfg := baseValidConfig(t)
		cfg.Backchannel.EnforceHints = "strict"
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "backchannel.enforce_hints") {
			t.Fatalf("enforce_hints=strict must be rejected naming the key, got %v", err)
		}
	})

	t.Run("validate_enforce_hints_requires_approver_identity", func(t *testing.T) {
		for _, mode := range []string{"shadow", "on"} {
			cfg := baseValidConfig(t)
			cfg.Backchannel.EnforceHints = mode
			cfg.Backchannel.RequireApproverIdentity = false
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "backchannel.enforce_hints") ||
				!strings.Contains(err.Error(), "backchannel.require_approver_identity") {
				t.Errorf("enforce_hints=%q without require_approver_identity must be rejected naming both keys, got %v", mode, err)
			}
		}
	})
}

// token.scope_rules: off by default, the env var reaches it, and Validate
// refuses anything but off, shadow or enforce, naming the key, so a typo never runs as
// off unnoticed.
func TestScopeRulesConfig(t *testing.T) {
	t.Run("default", func(t *testing.T) {
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if cfg.Token.ScopeRules != "off" {
			t.Errorf("token.scope_rules must default to off, got %q", cfg.Token.ScopeRules)
		}
	})

	t.Run("env", func(t *testing.T) {
		for _, mode := range []string{"shadow", "enforce"} {
			t.Setenv("ZEROID_SCOPE_RULES", mode)
			cfg, err := LoadConfig("")
			if err != nil {
				t.Fatalf("LoadConfig failed: %v", err)
			}
			if cfg.Token.ScopeRules != mode {
				t.Errorf("ZEROID_SCOPE_RULES=%s did not reach token.scope_rules, got %q", mode, cfg.Token.ScopeRules)
			}
		}
	})

	t.Run("validate", func(t *testing.T) {
		for _, mode := range []string{"", "off", "shadow", "enforce"} {
			cfg := baseValidConfig(t)
			cfg.Token.ScopeRules = mode
			if err := cfg.Validate(); err != nil {
				t.Errorf("scope_rules=%q must validate, got %v", mode, err)
			}
		}
		for _, mode := range []string{"on", "SHADOW", "Enforce"} {
			cfg := baseValidConfig(t)
			cfg.Token.ScopeRules = mode
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "token.scope_rules") {
				t.Errorf("scope_rules=%q must be rejected naming the key, got %v", mode, err)
			}
		}
	})
}

// Ratchet: every `# Env: ZEROID_*` line in the shipped sample config must name a
// variable the loader actually reads.
//
// zeroid.yaml is the discovery surface operators work from, and there is no
// generic ZEROID_ prefix loader behind it — envMapping is an explicit table, so
// documenting a variable and wiring it are separate acts that silently drift.
// That is exactly how the two client_auth knobs shipped documented-but-dead.
func TestSampleConfigEnvVarsAreAllWired(t *testing.T) {
	raw, err := os.ReadFile("zeroid.yaml")
	if err != nil {
		t.Skipf("zeroid.yaml not readable: %v", err)
	}
	envRef := regexp.MustCompile(`ZEROID_[A-Z0-9_]+`)
	documented := map[string]bool{}
	for _, line := range strings.Split(string(raw), "\n") {
		if !strings.Contains(line, "# Env:") {
			continue
		}
		for _, name := range envRef.FindAllString(line, -1) {
			documented[name] = true
		}
	}
	if len(documented) == 0 {
		t.Fatal("found no `# Env:` lines in zeroid.yaml — the ratchet is not actually checking anything")
	}

	for name := range documented {
		if _, ok := envMapping[name]; !ok {
			t.Errorf("zeroid.yaml documents %s but envMapping never reads it — it is dead config", name)
		}
	}
}

// TestValidateRegistrationEndpoint pins token.registration_endpoint's shape
// rules. The value is published verbatim as registration_endpoint in AS
// metadata, so anything a client could not safely register against is refused
// at load rather than advertised.
func TestValidateRegistrationEndpoint(t *testing.T) {
	const (
		httpsIssuer = "https://auth.example.com"
		httpIssuer  = "http://zeroid:8051"
	)
	cases := []struct {
		name    string
		input   string
		issuer  string // "" means httpsIssuer
		wantErr string // substring; "" means success
	}{
		{"empty_keeps_default", "", "", ""},
		{"https", "https://register.example.com/oauth/register", "", ""},
		{"https_with_port_and_query", "https://register.example.com:8443/r?tenant=a", "", ""},
		{"https_port_max", "https://register.example.com:65535/r", "", ""},
		{"https_idn_in_xn_form", "https://xn--bcher-kva.example/r", "", ""},
		{"http_localhost", "http://localhost:3000/register", "", ""},
		{"http_loopback_v4", "http://127.0.0.1:3000/register", "", ""},
		{"http_loopback_v6", "http://[::1]:3000/register", "", ""},
		{"http_beside_http_issuer", "http://console:3000/oauth/register", httpIssuer, ""},
		{"https_beside_http_issuer", "https://register.example.com/r", httpIssuer, ""},

		{"http_non_loopback", "http://register.example.com/register", "", "http is accepted only for a loopback host or when token.issuer is itself http"},
		{"http_non_loopback_https_issuer_cluster_name", "http://console:3000/oauth/register", "", "must use https"},
		{"http_name_resolving_loopback_is_not_trusted", "http://localhost.example.com/register", "", "http is accepted only for a loopback host"},
		{"relative", "/oauth2/register", "", "absolute URL with a host"},
		{"no_scheme", "register.example.com/register", "", "absolute URL with a host"},
		{"other_scheme", "ftp://register.example.com/register", "", "must use https"},
		{"other_scheme_http_issuer", "ftp://register.example.com/register", httpIssuer, "must use https"},
		{"javascript_scheme", "javascript://register.example.com/x", "", "must use https"},
		{"userinfo", "https://user:pass@register.example.com/register", "", "must not contain user-info"},
		{"fragment", "https://register.example.com/register#x", "", "must not contain a fragment"},
		{"empty_fragment", "https://register.example.com/register#", "", "must not contain a fragment"},
		{"unparseable", "https://register.example.com/%zz", "", "must be a valid URL"},

		{"leading_space", " https://register.example.com/r", "", "whitespace or control characters"},
		{"trailing_space", "https://register.example.com/r ", "", "whitespace or control characters"},
		{"trailing_newline", "https://register.example.com/r\n", "", "whitespace or control characters"},
		{"inner_space", "https://register.example.com/a b", "", "whitespace or control characters"},
		{"tab", "https://register.example.com/\tr", "", "whitespace or control characters"},
		{"nul", "https://register.example.com/r\x00", "", "whitespace or control characters"},
		{"unicode_space", "https://register.example.com/r\u00a0", "", "whitespace or control characters"},

		{"unicode_host", "https://bücher.example/r", "", "host must be ASCII"},
		{"percent_encoded_unicode_host", "https://b%C3%BCcher.example/r", "", "host must be ASCII"},

		{"port_zero", "https://register.example.com:0/r", "", "port must be a number from 1 to 65535"},
		{"port_too_large", "https://register.example.com:65536/r", "", "port must be a number from 1 to 65535"},
		{"port_empty", "https://register.example.com:/r", "", "port must be a number from 1 to 65535"},
		{"port_non_numeric", "https://register.example.com:abc/r", "", "must be a valid URL"},

		{"uppercase_scheme", "HTTPS://register.example.com/r", "", "canonical form"},
		{"uppercase_host", "https://Register.Example.com/r", "", "canonical form"},
		{"non_ascii_path", "https://register.example.com/régister", "", "canonical form"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			issuer := tc.issuer
			if issuer == "" {
				issuer = httpsIssuer
			}
			err := validateRegistrationEndpoint(tc.input, issuer)
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("validateRegistrationEndpoint(%q, %q) unexpected error: %v", tc.input, issuer, err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("validateRegistrationEndpoint(%q, %q) = %v, want error containing %q", tc.input, issuer, err, tc.wantErr)
			}
		})
	}
}

// TestValidateRegistrationEndpoint_CanonicalFormInError pins that a
// non-canonical value is rejected (not rewritten) and the error names the form
// to use instead.
func TestValidateRegistrationEndpoint_CanonicalFormInError(t *testing.T) {
	err := validateRegistrationEndpoint("HTTPS://Register.Example.com/r", "https://auth.example.com")
	if err == nil || !strings.Contains(err.Error(), `want "https://register.example.com/r"`) {
		t.Fatalf("got %v, want the canonical form in the error", err)
	}
}

// TestURLValidatorsDoNotEchoCredentials pins that neither the issuer nor the
// registration_endpoint validator quotes user-info back in its error — on any
// rejection path, including values that fail to parse at all, where the
// standard library's own error would repeat the whole URL.
func TestURLValidatorsDoNotEchoCredentials(t *testing.T) {
	const secret = "hunter2-s3cret"
	inputs := []string{
		"https://admin:" + secret + "@register.example.com/r",      // user-info rejection
		"https://admin:" + secret + "@register.example.com:abc/r",  // parse failure (bad port)
		"https://admin:" + secret + "@register.example.com/%zz",    // parse failure (bad escape)
		"http://admin:" + secret + "@register.example.com/r",       // scheme rejection path
		"ftp://admin:" + secret + "@register.example.com/r",        // other scheme
		" https://admin:" + secret + "@register.example.com/r",     // whitespace
		"https://admin:" + secret + "@register.example.com/r#frag", // fragment
		"https://admin:" + secret + "@register.example.com:0/r",    // port
		"https://admin:" + secret + "@register.example.com/",       // issuer trailing slash
		"https://admin:" + secret + "@register.example.com/r?x=1",  // issuer query
		"https://admin:" + secret + "@register.example.com/r#f",    // issuer fragment
		"https://admin:" + secret + "@bücher.example/r",            // non-ASCII host
	}
	for _, in := range inputs {
		for name, err := range map[string]error{
			"registration_endpoint": validateRegistrationEndpoint(in, "https://auth.example.com"),
			"issuer":                validateIssuer(in),
		} {
			if err == nil {
				t.Errorf("%s: %q unexpectedly accepted", name, in)
				continue
			}
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: error for %q leaks the password: %v", name, in, err)
			}
		}
	}
}

func TestRedactUserinfo(t *testing.T) {
	cases := map[string]string{
		"https://u:p@host/x":         "https://redacted@host/x",
		"https://u@host":             "https://redacted@host",
		"https://u:p@w@host:1/x?y#z": "https://redacted@host:1/x?y#z",
		"https://host/path@x":        "https://host/path@x",
		"https://host?q=a@b":         "https://host?q=a@b",
		"no-scheme@host":             "no-scheme@host",
		"":                           "",
	}
	for in, want := range cases {
		if got := redactUserinfo(in); got != want {
			t.Errorf("redactUserinfo(%q) = %q, want %q", in, got, want)
		}
	}
}

// The env var reaches the typed field, and Validate() runs the check so an
// invalid value fails config load instead of being advertised.
func TestRegistrationEndpointConfig(t *testing.T) {
	t.Run("env_var_wired", func(t *testing.T) {
		t.Setenv("ZEROID_REGISTRATION_ENDPOINT", "https://register.example.com/register")
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if cfg.Token.RegistrationEndpoint != "https://register.example.com/register" {
			t.Errorf("ZEROID_REGISTRATION_ENDPOINT did not reach token.registration_endpoint, got %q", cfg.Token.RegistrationEndpoint)
		}
	})

	t.Run("default_empty", func(t *testing.T) {
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig failed: %v", err)
		}
		if cfg.Token.RegistrationEndpoint != "" {
			t.Errorf("token.registration_endpoint must default to empty (advertise ZeroID's own), got %q", cfg.Token.RegistrationEndpoint)
		}
	})

	t.Run("validate_rejects_invalid", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.RegistrationEndpoint = "http://register.example.com/register"
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "token.registration_endpoint") {
			t.Fatalf("Validate must reject a non-loopback http registration endpoint, got: %v", err)
		}
	})

	t.Run("validate_accepts_valid", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.RegistrationEndpoint = "https://register.example.com/register"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate must accept an https registration endpoint: %v", err)
		}
	})

	// Validate threads token.issuer into the check: the same http value is
	// accepted beside an http issuer and refused beside an https one.
	t.Run("validate_uses_issuer_scheme", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.Issuer = "http://zeroid:8051"
		cfg.Token.RegistrationEndpoint = "http://console:3000/oauth/register"
		if err := cfg.Validate(); err != nil {
			t.Fatalf("Validate must accept an http registration endpoint beside an http issuer: %v", err)
		}
		cfg.Token.Issuer = "https://zeroid:8051"
		if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "token.registration_endpoint") {
			t.Fatalf("Validate must refuse an http registration endpoint beside an https issuer, got: %v", err)
		}
	})
}

// TestRefreshReuseGraceConfig pins token.refresh_reuse_grace_seconds: unset
// keeps the default (so a Config built in code, as embedders do, does not
// silently go strict), 0 disables the grace, and Validate refuses negative or
// over-long windows. The env var reaches the field.
func TestRefreshReuseGraceConfig(t *testing.T) {
	intPtr := func(v int) *int { return &v }

	t.Run("unset is the default", func(t *testing.T) {
		cfg := baseValidConfig(t)
		cfg.Token.RefreshReuseGraceSeconds = nil
		if err := cfg.Validate(); err != nil {
			t.Fatalf("unset grace must validate: %v", err)
		}
		if got := cfg.Token.RefreshReuseGrace(); got != domain.RefreshTokenReuseGraceWindow {
			t.Fatalf("unset grace = %v, want the default %v", got, domain.RefreshTokenReuseGraceWindow)
		}
	})
	for _, ok := range []int{0, 1, domain.MaxRefreshTokenReuseGraceSeconds} {
		t.Run(fmt.Sprintf("%d accepted", ok), func(t *testing.T) {
			cfg := baseValidConfig(t)
			cfg.Token.RefreshReuseGraceSeconds = intPtr(ok)
			if err := cfg.Validate(); err != nil {
				t.Fatalf("grace %d must validate: %v", ok, err)
			}
			if got := cfg.Token.RefreshReuseGrace(); got != time.Duration(ok)*time.Second {
				t.Fatalf("grace %d resolved to %v", ok, got)
			}
		})
	}
	for _, bad := range []int{-1, domain.MaxRefreshTokenReuseGraceSeconds + 1} {
		t.Run(fmt.Sprintf("%d rejected", bad), func(t *testing.T) {
			cfg := baseValidConfig(t)
			cfg.Token.RefreshReuseGraceSeconds = intPtr(bad)
			err := cfg.Validate()
			if err == nil || !strings.Contains(err.Error(), "token.refresh_reuse_grace_seconds must be between 0 and 300") {
				t.Fatalf("grace %d must be rejected, got: %v", bad, err)
			}
		})
	}
	t.Run("env var reaches the config", func(t *testing.T) {
		t.Setenv("ZEROID_REFRESH_REUSE_GRACE_SECONDS", "0")
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.Token.RefreshReuseGraceSeconds == nil || *cfg.Token.RefreshReuseGraceSeconds != 0 {
			t.Fatalf("ZEROID_REFRESH_REUSE_GRACE_SECONDS=0 did not reach token.refresh_reuse_grace_seconds: %v", cfg.Token.RefreshReuseGraceSeconds)
		}
		if cfg.Token.RefreshReuseGrace() != 0 {
			t.Fatal("0 must disable the grace")
		}
	})
	t.Run("loaded default is 10", func(t *testing.T) {
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("LoadConfig: %v", err)
		}
		if cfg.Token.RefreshReuseGrace() != 10*time.Second {
			t.Fatalf("default grace = %v, want 10s", cfg.Token.RefreshReuseGrace())
		}
	})
	t.Run("non-integer env var fails loud", func(t *testing.T) {
		t.Setenv("ZEROID_REFRESH_REUSE_GRACE_SECONDS", "ten")
		if _, err := LoadConfig(""); err == nil || !strings.Contains(err.Error(), "not a valid integer") {
			t.Fatalf("expected a not-a-valid-integer error, got %v", err)
		}
	})
}

// Trusted issuers come from one source. A deployment that reads
// account rows must not also carry static entries, which would be a second,
// unaudited trust list.
func TestConfig_FederationIssuerStore(t *testing.T) {
	static := domain.ExternalIssuerConfig{
		Issuer: "https://idp.example", JWKSURI: "https://idp.example/keys", Audience: "https://zeroid.example",
		ClaimMapping: map[string]string{"user_id": "sub"}, AllowedAccounts: []string{"acct"},
	}
	cases := []struct {
		name    string
		store   string
		static  bool
		wantErr string
	}{
		{name: "default config with static", store: "", static: true},
		{name: "config with static", store: "config", static: true},
		{name: "db alone", store: "db"},
		{name: "db with static is refused", store: "db", static: true, wantErr: "both set"},
		{name: "unknown store", store: "redis", wantErr: "must be config or db"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseValidConfig(t)
			cfg.Federation.IssuerStore = tc.store
			if tc.static {
				cfg.ExternalIssuers = []domain.ExternalIssuerConfig{static}
			}
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("err = %v, want %q", err, tc.wantErr)
			}
		})
	}
}

// TestConfig_FirstContactBounds: the first-contact bounds default from the
// loader, read from the environment, and refuse a negative value.
func TestConfig_FirstContactBounds(t *testing.T) {
	cfg := baseValidConfig(t)
	cfg.Federation.FirstContact = FirstContactConfig{RatePerMinute: -1}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "first_contact") {
		t.Fatalf("a negative rate: err = %v", err)
	}
	cfg.Federation.FirstContact = FirstContactConfig{}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("zero means the defaults: %v", err)
	}

	t.Setenv("ZEROID_HMAC_SECRET", "this-is-a-sufficiently-long-secret-key")
	loaded, err := LoadConfig("")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := loaded.Federation.FirstContact; got.RatePerMinute != 10 || got.MaxDiscoveredPerAccount != 500 {
		t.Fatalf("defaults = %+v, want 10 and 500", got)
	}
	t.Setenv("ZEROID_FEDERATION_FIRST_CONTACT_RATE_PER_MINUTE", "3")
	t.Setenv("ZEROID_FEDERATION_FIRST_CONTACT_MAX_DISCOVERED_PER_ACCOUNT", "40")
	loaded, err = LoadConfig("")
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	if got := loaded.Federation.FirstContact; got.RatePerMinute != 3 || got.MaxDiscoveredPerAccount != 40 {
		t.Fatalf("from the environment = %+v, want 3 and 40", got)
	}
}

// TestForwardedHeadersMode pins resolution of the forwarded-header trust mode,
// including the deprecated all-or-nothing flag it replaces.
func TestForwardedHeadersMode(t *testing.T) {
	cases := []struct {
		name    string
		mode    string
		legacy  bool
		want    string
		wantErr string
	}{
		{"unset and legacy off is none", "", false, ForwardedHeadersNone, ""},
		{"unset honours the legacy flag as proto_host", "", true, ForwardedHeadersProtoHost, ""},
		{"none", "none", false, ForwardedHeadersNone, ""},
		{"proto", "proto", false, ForwardedHeadersProto, ""},
		{"proto_host", "proto_host", false, ForwardedHeadersProtoHost, ""},
		{"surrounding space tolerated", "  proto ", false, ForwardedHeadersProto, ""},
		{"legacy flag agreeing with proto_host is fine", "proto_host", true, ForwardedHeadersProtoHost, ""},

		// Refused, never resolved: letting either win would decide whether
		// X-Forwarded-Host is trusted on the deployer's behalf.
		{"legacy flag with proto conflicts", "proto", true, "", "conflicts"},
		{"legacy flag with none conflicts", "none", true, "", "conflicts"},

		// An unknown mode must fail, not read as "none" — a typo like
		// "proto-host" silently trusting nothing would keep DPoP broken, and
		// one silently trusting everything would be worse.
		{"unknown mode", "proto-host", false, "", "not a known mode"},
		{"case matters", "Proto", false, "", "not a known mode"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			s := ServerConfig{ForwardedHeaders: tc.mode, TrustForwardedHeaders: tc.legacy}
			got, err := s.ForwardedHeadersMode()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("want error containing %q, got mode=%q err=%v", tc.wantErr, got, err)
				}
				return
			}
			if err != nil || got != tc.want {
				t.Fatalf("got (%q, %v), want (%q, nil)", got, err, tc.want)
			}
		})
	}
}

// A static issuer mapping a reserved key still loads, with one warning per
// key naming the issuer and the key: the grant ignores it.
func TestConfig_StaticIssuerReservedMappingWarns(t *testing.T) {
	var buf bytes.Buffer
	orig := log.Logger
	log.Logger = zerolog.New(&buf)
	t.Cleanup(func() { log.Logger = orig })

	cfg := baseValidConfig(t)
	cfg.ExternalIssuers = []domain.ExternalIssuerConfig{
		{
			Issuer: "https://idp.example", JWKSURI: "https://idp.example/keys", Audience: "https://zeroid.example",
			ClaimMapping:    map[string]string{"user_id": "sub", "role": "groups", "privilege_scope": "scp"},
			AllowedAccounts: []string{"acct"},
		},
		{
			Issuer: "https://clean.example", JWKSURI: "https://clean.example/keys", Audience: "https://zeroid.example",
			ClaimMapping: map[string]string{"user_id": "sub"}, AllowedAccounts: []string{"acct"},
		},
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a reserved key in a static issuer must not stop the boot: %v", err)
	}

	var got []string
	for _, line := range strings.Split(strings.TrimSpace(buf.String()), "\n") {
		var entry map[string]any
		if err := json.Unmarshal([]byte(line), &entry); err != nil {
			t.Fatalf("log line %q: %v", line, err)
		}
		if entry["level"] != "warn" {
			t.Fatalf("level = %v, want warn: %s", entry["level"], line)
		}
		got = append(got, fmt.Sprintf("%v %v", entry["issuer"], entry["key"]))
	}
	want := []string{"https://idp.example role", "https://idp.example privilege_scope"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("warnings = %v, want %v (one per reserved key, none for the clean issuer)", got, want)
	}
}

func TestConfig_SharedIssuersNeedAPinClaim(t *testing.T) {
	cfg := baseValidConfig(t)
	cfg.Federation.SharedIssuers = []domain.SharedIssuer{{Issuer: "https://accounts.google.com"}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "pin_claim") {
		t.Fatalf("err = %v", err)
	}
	cfg.Federation.SharedIssuers = []domain.SharedIssuer{{Issuer: "https://accounts.google.com", PinClaim: "hd"}}
	if err := cfg.Validate(); err != nil {
		t.Fatal(err)
	}
	cfg.Federation.SharedIssuers = []domain.SharedIssuer{{Issuer: "http://mockidp:8080/google", PinClaim: "hd"}}
	if err := cfg.Validate(); err == nil {
		t.Fatal("an http shared issuer needs allow_private_endpoints")
	}
	cfg.Federation.AllowPrivateEndpoints = true
	if err := cfg.Validate(); err != nil {
		t.Fatalf("local mock as a shared issuer: %v", err)
	}
}

func TestConfig_StaticIssuerCannotBeSelf(t *testing.T) {
	cfg := baseValidConfig(t)
	cfg.ExternalIssuers = []domain.ExternalIssuerConfig{{
		Issuer: cfg.Token.Issuer + "/", JWKSURI: cfg.Token.Issuer + "/.well-known/jwks.json", Audience: "x",
		ClaimMapping: map[string]string{"user_id": "sub"}, AllowedAccounts: []string{"acct"},
	}}
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "own issuer") {
		t.Fatalf("err = %v", err)
	}
}

// TestValidateRejectsBadForwardedHeaders confirms the resolution errors stop
// startup, in every environment — neither case is ever right.
func TestValidateRejectsBadForwardedHeaders(t *testing.T) {
	for _, s := range []ServerConfig{
		{ForwardedHeaders: "everything"},
		{ForwardedHeaders: ForwardedHeadersProto, TrustForwardedHeaders: true},
	} {
		cfg := baseValidConfig(t)
		cfg.Server.ForwardedHeaders = s.ForwardedHeaders
		cfg.Server.TrustForwardedHeaders = s.TrustForwardedHeaders
		if err := cfg.Validate(); err == nil {
			t.Errorf("Validate accepted forwarded_headers=%q trust_forwarded_headers=%v",
				s.ForwardedHeaders, s.TrustForwardedHeaders)
		}
	}

	cfg := baseValidConfig(t)
	cfg.Server.ForwardedHeaders = ForwardedHeadersProto
	if err := cfg.Validate(); err != nil {
		t.Fatalf("control: proto must validate, got %v", err)
	}
}

// TestLoadForwardedHeaders pins the env var and the default, through the real
// loader. The default must stay EMPTY rather than "none": empty defers to the
// deprecated flag, so an existing deployment running
// ZEROID_TRUST_FORWARDED_HEADERS=true keeps its behaviour instead of hitting
// the conflict error on upgrade.
func TestLoadForwardedHeaders(t *testing.T) {
	t.Run("default is unset and resolves to none", func(t *testing.T) {
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatal(err)
		}
		if cfg.Server.ForwardedHeaders != "" {
			t.Fatalf("default forwarded_headers = %q, want empty", cfg.Server.ForwardedHeaders)
		}
		if m, _ := cfg.Server.ForwardedHeadersMode(); m != ForwardedHeadersNone {
			t.Fatalf("default resolves to %q, want none", m)
		}
	})

	t.Run("env var binds", func(t *testing.T) {
		t.Setenv("ZEROID_FORWARDED_HEADERS", "proto")
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatal(err)
		}
		if m, _ := cfg.Server.ForwardedHeadersMode(); m != ForwardedHeadersProto {
			t.Fatalf("ZEROID_FORWARDED_HEADERS=proto resolved to %q", m)
		}
	})

	t.Run("legacy env var alone still works on upgrade", func(t *testing.T) {
		t.Setenv("ZEROID_TRUST_FORWARDED_HEADERS", "true")
		cfg, err := LoadConfig("")
		if err != nil {
			t.Fatalf("an existing deployment must not fail to start: %v", err)
		}
		if m, _ := cfg.Server.ForwardedHeadersMode(); m != ForwardedHeadersProtoHost {
			t.Fatalf("legacy flag resolved to %q, want proto_host", m)
		}
	})
}

func TestValidateReservedClientIDs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		names    []string
		prefixes []string
		wantErr  bool
	}{
		{"none", nil, nil, false},
		{"names and prefixes", []string{"billing"}, []string{"svc-"}, false},
		{"empty name", []string{" "}, nil, true},
		{"name with #", []string{"https://iss#sub"}, nil, true},
		{"empty prefix reserves everything", nil, []string{""}, true},
		{"invisible-only prefix reserves everything", nil, []string{"\u200b"}, true},
		{"invisible-only name", []string{"\u00a0\u200d"}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseValidConfig(t)
			cfg.ReservedClientIDs = ReservedClientIDsConfig{Names: tc.names, Prefixes: tc.prefixes}
			err := cfg.Validate()
			if tc.wantErr != (err != nil) {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

// The external-principal subject verification is on unless a deployment
// opts out, and the opt-out is reachable from the environment.
func TestAllowUnverifiedExternalPrincipalSubjectConfig(t *testing.T) {
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if cfg.Token.AllowUnverifiedExternalPrincipalSubject {
		t.Fatal("allow_unverified_external_principal_subject must default to false")
	}

	t.Setenv("ZEROID_ALLOW_UNVERIFIED_EXTERNAL_PRINCIPAL_SUBJECT", "true")
	cfg, err = LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if !cfg.Token.AllowUnverifiedExternalPrincipalSubject {
		t.Error("ZEROID_ALLOW_UNVERIFIED_EXTERNAL_PRINCIPAL_SUBJECT=true did not reach token")
	}

	t.Setenv("ZEROID_ALLOW_UNVERIFIED_EXTERNAL_PRINCIPAL_SUBJECT", "ture")
	if _, err := LoadConfig(""); err == nil {
		t.Error("a typo'd bool must fail the load, not keep the default")
	}
}

// withWorkload sets a valid workload issuer and one client on a service
// tokens block, then applies f.
func withWorkload(f func(*ServiceTokensConfig)) func(*ServiceTokensConfig) {
	return func(c *ServiceTokensConfig) {
		c.WorkloadIssuer = ServiceWorkloadIssuerConfig{
			Issuer:  "https://oidc.eks.us-east-1.amazonaws.com/id/ABC",
			JWKSURI: "https://oidc.eks.us-east-1.amazonaws.com/id/ABC/keys",
		}
		c.WorkloadClients = map[string]string{"svc-edge-sync": "system:serviceaccount:javelin-dev1:highflame-edge-sync-api"}
		if f != nil {
			f(c)
		}
	}
}

func TestValidateServiceTokens(t *testing.T) {
	tenant := ServiceTokensConfig{AccountID: "platform", ProjectID: "services"}
	with := func(f func(*ServiceTokensConfig)) ServiceTokensConfig {
		c := tenant
		f(&c)
		return c
	}
	for _, tc := range []struct {
		name    string
		cfg     ServiceTokensConfig
		wantErr bool
	}{
		{"off", ServiceTokensConfig{}, false},
		{"tenant only", tenant, false},
		{"full", with(func(c *ServiceTokensConfig) {
			c.AssertedTenantClients = []string{"svc-jobs"}
			c.SessionBrokerClients = []string{"svc-broker"}
			c.ServedResources = map[string][]string{"svc-gw": {"https://mcp.example.test/", "urn:svc:x"}}
		}), false},
		{"half a tenant", ServiceTokensConfig{AccountID: "platform"}, true},
		{"spaced tenant", ServiceTokensConfig{AccountID: " platform", ProjectID: "services"}, true},
		{"lists with no tenant", ServiceTokensConfig{AssertedTenantClients: []string{"svc-jobs"}}, true},
		{"brokers with no tenant", ServiceTokensConfig{SessionBrokerClients: []string{"svc-broker"}}, true},
		{"served with no tenant", ServiceTokensConfig{ServedResources: map[string][]string{"svc-gw": {"urn:x"}}}, true},
		{"empty client", with(func(c *ServiceTokensConfig) { c.AssertedTenantClients = []string{""} }), true},
		{"spaced client", with(func(c *ServiceTokensConfig) { c.SessionBrokerClients = []string{"svc-broker "} }), true},
		{"relative resource", with(func(c *ServiceTokensConfig) { c.ServedResources = map[string][]string{"svc-gw": {"/mcp/"}} }), true},
		{"resource with fragment", with(func(c *ServiceTokensConfig) { c.ServedResources = map[string][]string{"svc-gw": {"https://x.test/#a"}} }), true},
		{"empty served client", with(func(c *ServiceTokensConfig) { c.ServedResources = map[string][]string{"": {"urn:x"}} }), true},

		// Workload-token clients (CAP-IDN-038).
		{"workload issuer and clients", with(withWorkload(nil)), false},
		{"workload age cap at the ceiling", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.MaxTokenAgeSeconds = 3600 })), false},
		{"http jwks on an allowed private endpoint", with(withWorkload(func(c *ServiceTokensConfig) {
			c.WorkloadIssuer.JWKSURI, c.WorkloadIssuer.AllowPrivateEndpoints = "http://127.0.0.1:8080/keys", true
		})), false},
		{"workload with no tenant", ServiceTokensConfig{WorkloadIssuer: ServiceWorkloadIssuerConfig{Issuer: "https://oidc.test"}}, true},
		{"workload clients with no tenant", ServiceTokensConfig{WorkloadClients: map[string]string{"svc-x": "system:serviceaccount:a:b"}}, true},
		{"workload issuer with no clients", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadClients = nil })), true},
		{"workload clients with no issuer", with(func(c *ServiceTokensConfig) {
			c.WorkloadClients = map[string]string{"svc-x": "system:serviceaccount:a:b"}
		}), true},
		{"http issuer", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.Issuer = "http://oidc.test" })), true},
		{"http jwks without the private hatch", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.JWKSURI = "http://oidc.test/keys" })), true},
		{"http issuer even with the private hatch", with(withWorkload(func(c *ServiceTokensConfig) {
			c.WorkloadIssuer.Issuer, c.WorkloadIssuer.AllowPrivateEndpoints = "http://oidc.test", true
		})), true},
		{"no jwks", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.JWKSURI = "" })), true},
		{"jwks with userinfo", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.JWKSURI = "https://u:p@oidc.test/keys" })), true},
		{"issuer with a fragment", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.Issuer = "https://oidc.test/#a" })), true},
		{"negative age cap", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.MaxTokenAgeSeconds = -1 })), true},
		{"age cap over an hour", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadIssuer.MaxTokenAgeSeconds = 3601 })), true},
		{"empty workload client", with(withWorkload(func(c *ServiceTokensConfig) {
			c.WorkloadClients = map[string]string{"": "system:serviceaccount:a:b"}
		})), true},
		{"empty workload subject", with(withWorkload(func(c *ServiceTokensConfig) { c.WorkloadClients = map[string]string{"svc-x": ""} })), true},
		{"spaced workload subject", with(withWorkload(func(c *ServiceTokensConfig) {
			c.WorkloadClients = map[string]string{"svc-x": " system:serviceaccount:a:b"}
		})), true},
		{"two clients share a subject", with(withWorkload(func(c *ServiceTokensConfig) {
			c.WorkloadClients = map[string]string{"svc-x": "system:serviceaccount:a:b", "svc-y": "system:serviceaccount:a:b"}
		})), true},
		{"a workload client that is not reserved", with(withWorkload(func(c *ServiceTokensConfig) {
			c.WorkloadClients = map[string]string{"edge-sync": "system:serviceaccount:a:b"}
		})), true},

		// Exchange-only resources.
		{"exchange-only resources", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"svc-gw": {"https://cloud.example.test", "urn:cloud:x"}}
		}), false},
		{"exchange-only with no tenant", ServiceTokensConfig{ExchangeOnlyResources: map[string][]string{"svc-gw": {"urn:x"}}}, true},
		{"exchange-only client that is not reserved", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"edge-gw": {"urn:x"}}
		}), true},
		{"empty exchange-only client", with(func(c *ServiceTokensConfig) { c.ExchangeOnlyResources = map[string][]string{"": {"urn:x"}} }), true},
		{"relative exchange-only resource", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"svc-gw": {"/cloud"}}
		}), true},
		{"exchange-only resource with fragment", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"svc-gw": {"https://cloud.test/#a"}}
		}), true},
		{"one resource under two clients", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"svc-gw": {"urn:x"}, "svc-jobs": {"urn:x"}}
		}), true},
		{"an exchange-only namespace", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"svc-gw": {"https://gw.test/federated/"}, "svc-jobs": {"https://gw.test/federated-x"}}
		}), false},
		{"a namespace over another client's resource", with(func(c *ServiceTokensConfig) {
			c.ExchangeOnlyResources = map[string][]string{"svc-gw": {"https://gw.test/federated/"}, "svc-jobs": {"https://gw.test/federated/a"}}
		}), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cfg := baseValidConfig(t)
			cfg.ServiceTokens = tc.cfg
			cfg.ReservedClientIDs = ReservedClientIDsConfig{Prefixes: []string{"svc-"}}
			err := cfg.Validate()
			if tc.wantErr != (err != nil) {
				t.Fatalf("Validate() = %v, wantErr %v", err, tc.wantErr)
			}
		})
	}
}

func TestLoadServiceTokensFromYAML(t *testing.T) {
	path := t.TempDir() + "/zeroid.yaml"
	yml := `service_tokens:
  account_id: platform
  project_id: services
  asserted_tenant_clients: ["svc-jobs"]
  session_broker_clients: ["svc-broker"]
  served_resources:
    svc-gw: ["https://mcp.example.test/"]
`
	if err := os.WriteFile(path, []byte(yml), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadConfig(path)
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	st := cfg.ServiceTokens
	if st.AccountID != "platform" || st.ProjectID != "services" ||
		len(st.AssertedTenantClients) != 1 || len(st.SessionBrokerClients) != 1 ||
		len(st.ServedResources["svc-gw"]) != 1 || st.ServedResources["svc-gw"][0] != "https://mcp.example.test/" {
		t.Fatalf("service_tokens did not load: %+v", st)
	}

	off, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig: %v", err)
	}
	if off.ServiceTokens.AccountID != "" {
		t.Fatal("service_tokens must be off by default")
	}
}

func TestValidateAAuthMetadataURLs(t *testing.T) {
	base := func(t *testing.T) Config {
		cfg := baseValidConfig(t)
		cfg.Federation.IssuerStore = "db"
		cfg.AAuth.AgentProvider = AAuthAgentProviderConfig{Enabled: true, SigningKeyPath: "/keys/aauth.pem"}
		return cfg
	}
	cfg := base(t)
	cfg.AAuth.AgentProvider.LogoURI = "https://example.com/logo.svg"
	cfg.AAuth.AgentProvider.Description = "not a URL, and not checked as one"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("valid metadata refused: %v", err)
	}

	for _, bad := range []string{"http://example.com/logo.svg", "logo.svg", "https://", "https://:443", "https://user:pw@example.com/tos"} {
		cfg := base(t)
		cfg.AAuth.AgentProvider.TOSURI = bad
		err := cfg.Validate()
		if err == nil || !strings.Contains(err.Error(), "aauth.agent_provider.tos_uri must be an https URL") {
			t.Errorf("tos_uri %q: got %v, want the https refusal", bad, err)
		}
	}
}

// TestLoadAAuthRetiredKeysFromEnv: rotation is configurable from env alone,
// as comma-separated retired key paths.
func TestLoadAAuthRetiredKeysFromEnv(t *testing.T) {
	t.Setenv("ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_PATHS", "/keys/a.pem, /keys/b.jwk")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AAuth.AgentProvider.RetiredSigningKeyPaths; len(got) != 2 || got[0] != "/keys/a.pem" || got[1] != "/keys/b.jwk" {
		t.Fatalf("retired paths: %q", got)
	}
}

// TestAAuthRetiredKeyIDsRefused: retired_signing_key_ids is no longer read. A
// deployment that set it fails at startup instead of publishing its retired
// keys under different kids.
func TestAAuthRetiredKeyIDsRefused(t *testing.T) {
	t.Setenv("ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_PATHS", "/keys/a.pem")
	t.Setenv("ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_IDS", "key-a")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	valid := baseValidConfig(t)
	valid.Federation.IssuerStore = "db"
	valid.AAuth = cfg.AAuth
	valid.AAuth.AgentProvider.Enabled, valid.AAuth.AgentProvider.SigningKeyPath = true, "/keys/current.pem"
	if err := valid.Validate(); err == nil || !strings.Contains(err.Error(), "retired_signing_key_ids is no longer supported") {
		t.Fatalf("want retired_signing_key_ids refused, got %v", err)
	}
}

// TestAAuthRetiredKeysEmptyPathRefused: a stray comma in the paths is refused.
func TestAAuthRetiredKeysEmptyPathRefused(t *testing.T) {
	t.Setenv("ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_PATHS", "/keys/a.pem,,/keys/b.pem")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if got := cfg.AAuth.AgentProvider.RetiredSigningKeyPaths; len(got) != 3 || got[1] != "" {
		t.Fatalf("retired paths: %q", got)
	}
	valid := baseValidConfig(t)
	valid.Federation.IssuerStore = "db"
	valid.AAuth = cfg.AAuth
	valid.AAuth.AgentProvider.Enabled, valid.AAuth.AgentProvider.SigningKeyPath = true, "/keys/current.pem"
	if err := valid.Validate(); err == nil || !strings.Contains(err.Error(), "empty entry") {
		t.Fatalf("want the empty path refused, got %v", err)
	}
}

func TestLoadAAuthRetiredKeysEmptyEnv(t *testing.T) {
	t.Setenv("ZEROID_AAUTH_AGENT_PROVIDER_RETIRED_SIGNING_KEY_PATHS", "")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if len(cfg.AAuth.AgentProvider.RetiredSigningKeyPaths) != 0 {
		t.Fatalf("an empty value is no retired key, got %q", cfg.AAuth.AgentProvider.RetiredSigningKeyPaths)
	}
}

func TestValidateAAuthIssuer(t *testing.T) {
	base := func(t *testing.T) Config {
		cfg := baseValidConfig(t)
		cfg.Federation.IssuerStore = "db"
		cfg.AAuth.AgentProvider = AAuthAgentProviderConfig{Enabled: true, SigningKeyPath: "/keys/aauth.pem"}
		return cfg
	}

	cfg := base(t)
	if err := cfg.Validate(); err != nil || cfg.AAuthAgentProviderIssuer() != cfg.Token.Issuer {
		t.Fatalf("a valid token.issuer serves as the AAuth issuer: err %v, issuer %q", err, cfg.AAuthAgentProviderIssuer())
	}

	cfg = base(t)
	cfg.Token.Issuer = "https://auth.example.com/zeroid" // a path: not an AAuth server identifier
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "set aauth.agent_provider.issuer") {
		t.Fatalf("an unusable token.issuer and no aauth.agent_provider.issuer: got %v", err)
	}
	cfg.AAuth.AgentProvider.Issuer = "https://agents.example.com"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("aauth.agent_provider.issuer gives the Agent Provider its own issuer: %v", err)
	}
	if cfg.AAuthAgentProviderIssuer() != "https://agents.example.com" {
		t.Fatalf("AAuthIssuer = %q", cfg.AAuthAgentProviderIssuer())
	}

	cfg = base(t)
	cfg.AAuth.AgentProvider.Issuer = "https://agents.example.com:8443"
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "aauth.agent_provider.issuer must be an AAuth server identifier") {
		t.Fatalf("an aauth.agent_provider.issuer with a port: got %v", err)
	}

	cfg = base(t)
	cfg.AAuth.AgentProvider.Enabled = false
	cfg.Token.Issuer = "http://localhost:8899"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("off, the issuer is not checked: %v", err)
	}
}

func TestLoadAAuthIssuerFromEnv(t *testing.T) {
	t.Setenv("ZEROID_AAUTH_AGENT_PROVIDER_ISSUER", "https://agents.example.com")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.AAuth.AgentProvider.Issuer != "https://agents.example.com" {
		t.Fatalf("aauth.agent_provider.issuer from env: %q", cfg.AAuth.AgentProvider.Issuer)
	}
}

// TestValidateAAuthPersonServer: the Person Server needs an AAuth server
// identifier as its issuer (by default the Agent Provider's) and a key of
// its own.
func TestValidateAAuthPersonServer(t *testing.T) {
	base := func(t *testing.T) Config {
		cfg := baseValidConfig(t)
		cfg.Federation.IssuerStore = "db"
		cfg.AAuth.AgentProvider = AAuthAgentProviderConfig{Enabled: true, SigningKeyPath: "/keys/ap.pem", Issuer: "https://agents.example.com"}
		cfg.AAuth.PersonServer = AAuthPersonServerConfig{Enabled: true, SigningKeyPath: "/keys/ps.pem", SubjectSecret: strings.Repeat("s", 32)}
		return cfg
	}

	cfg := base(t)
	if err := cfg.Validate(); err != nil || cfg.AAuthPersonServerIssuer() != "https://agents.example.com" {
		t.Fatalf("the Agent Provider's issuer is shared by default: err %v, issuer %q", err, cfg.AAuthPersonServerIssuer())
	}

	for name, tc := range map[string]struct {
		edit func(*Config)
		want string
	}{
		"no key":               {func(c *Config) { c.AAuth.PersonServer.SigningKeyPath = "" }, "aauth.person_server.signing_key_path is required"},
		"issuer w/ port":       {func(c *Config) { c.AAuth.PersonServer.Issuer = "https://ps.example.com:8443" }, "set aauth.person_server.issuer"},
		"empty retired":        {func(c *Config) { c.AAuth.PersonServer.RetiredSigningKeyPaths = []string{""} }, "aauth.person_server.retired_signing_key_paths has an empty entry"},
		"short secret":         {func(c *Config) { c.AAuth.PersonServer.SubjectSecret = "short" }, "aauth.person_server.subject_secret must be at least 32 bytes"},
		"long consent":         {func(c *Config) { c.AAuth.PersonServer.ConsentTTLSeconds = 91 * 24 * 3600 }, "aauth.person_server.consent_ttl_seconds must be"},
		"negative limit":       {func(c *Config) { c.AAuth.PersonServer.RequestsPerMinute = -1 }, "aauth.person_server.requests_per_minute"},
		"http logo":            {func(c *Config) { c.AAuth.PersonServer.LogoURI = "http://acme.example/logo.svg" }, "aauth.person_server.logo_uri must be an https URL"},
		"http interaction":     {func(c *Config) { c.AAuth.PersonServer.InteractionURL = "http://consent.example.com" }, "aauth.person_server.interaction_url must be an https URL"},
		"interaction userinfo": {func(c *Config) { c.AAuth.PersonServer.InteractionURL = "https://u:p@consent.example.com" }, "aauth.person_server.interaction_url must be an https URL"},
		"interaction no host":  {func(c *Config) { c.AAuth.PersonServer.InteractionURL = "https://:443/consent" }, "aauth.person_server.interaction_url must be an https URL"},
		"interaction query":    {func(c *Config) { c.AAuth.PersonServer.InteractionURL = "https://consent.example.com/aauth?tenant=a" }, "aauth.person_server.interaction_url must be an https URL"},
		"no usable issuer": {func(c *Config) {
			c.AAuth.AgentProvider = AAuthAgentProviderConfig{}
			c.Token.Issuer = "https://auth.example.com/zeroid"
		}, "set aauth.person_server.issuer"},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := base(t)
			tc.edit(&cfg)
			if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("want %q, got %v", tc.want, err)
			}
		})
	}

	cfg = base(t)
	cfg.AAuth.PersonServer.InteractionURL = "https://consent.example.com/aauth"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a public interaction URL: %v", err)
	}
	cfg.AAuth.PersonServer.InteractionURL = "https://10.0.0.5/consent"
	if err := cfg.Validate(); err != nil {
		t.Fatalf("a consent page on an internal network: %v", err)
	}

	cfg = base(t)
	cfg.AAuth.PersonServer.Issuer = "https://people.example.com"
	if err := cfg.Validate(); err != nil || cfg.AAuthPersonServerIssuer() != "https://people.example.com" {
		t.Fatalf("an issuer of its own: err %v, issuer %q", err, cfg.AAuthPersonServerIssuer())
	}

	cfg = base(t)
	cfg.AAuth.PersonServer = AAuthPersonServerConfig{}
	cfg.AAuth.AgentProvider.SigningKeyPath = ""
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "aauth.agent_provider.signing_key_path is required") {
		t.Fatalf("the Agent Provider's own key checks are unchanged: %v", err)
	}
}

func TestLoadAAuthPersonServerFromEnv(t *testing.T) {
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_ENABLED", "true")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_ISSUER", "https://people.example.com")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_RETIRED_SIGNING_KEY_PATHS", "/a.pem,/b.pem")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_SUBJECT_SECRET", "s3cret")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_CONSENT_TTL_SECONDS", "3600")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_INTERACTION_URL", "https://consent.example.com")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_REQUESTS_PER_MINUTE", "30")
	t.Setenv("ZEROID_AAUTH_PERSON_SERVER_NAME", "Acme approvals")
	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatal(err)
	}
	ps := cfg.AAuth.PersonServer
	if !ps.Enabled || ps.Issuer != "https://people.example.com" || len(ps.RetiredSigningKeyPaths) != 2 ||
		ps.SubjectSecret != "s3cret" || ps.ConsentTTLSeconds != 3600 || ps.InteractionURL != "https://consent.example.com" || ps.RequestsPerMinute != 30 || ps.Name != "Acme approvals" {
		t.Fatalf("aauth.person_server from env: %+v", ps)
	}
}

// TestValidateAAuthEnrollmentOutlivesCredentials: a refresh reads the
// enrollment's first agent token, so an enrollment may not outlast how long
// credential rows are kept.
func TestValidateAAuthEnrollmentOutlivesCredentials(t *testing.T) {
	cfg := baseValidConfig(t)
	cfg.Federation.IssuerStore = "db"
	cfg.AAuth.AgentProvider = AAuthAgentProviderConfig{Enabled: true, SigningKeyPath: "/keys/aauth.pem", EnrollmentTTLSeconds: 7 * 24 * 3600}
	cfg.Token.MaxTTL, cfg.Token.AuditRetentionDays = 24*3600, 1
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "must not exceed how long credential rows are kept") {
		t.Fatalf("want the enrollment lifetime refused, got %v", err)
	}
	cfg.Token.AuditRetentionDays = 30
	if err := cfg.Validate(); err != nil {
		t.Fatalf("30 days of retention covers a 7-day enrollment: %v", err)
	}
}

// Exchange-only tokens go to third parties, which do not verify ML-DSA.
func TestPostQuantumRefusesExchangeOnly(t *testing.T) {
	cfg := baseValidConfig(t)
	cfg.Keys = KeysConfig{CryptoProfile: "post-quantum", MLDSAPrivateKeyPath: "m"}
	cfg.ServiceTokens = ServiceTokensConfig{
		AccountID: "platform", ProjectID: "services",
		ExchangeOnlyResources: map[string][]string{"svc": {"https://api.example/"}},
	}
	cfg.ReservedClientIDs.Names = []string{"svc"}
	err := cfg.Validate()
	if err == nil || !strings.Contains(err.Error(), "cannot be used with service_tokens.exchange_only_resources") {
		t.Fatalf("got %v", err)
	}
}

// Each signing option needs what it relies on; the default needs neither.
func TestValidateSigningKeyOptions(t *testing.T) {
	for name, tc := range map[string]struct {
		set     func(*KeysConfig)
		wantErr string
	}{
		"default":                    {func(*KeysConfig) {}, ""},
		"rsa":                        {func(k *KeysConfig) { k.RSAPrivateKeyPath, k.RSAPublicKeyPath = "a", "b" }, ""},
		"post-quantum without a key": {func(k *KeysConfig) { k.CryptoProfile = "post-quantum" }, "requires keys.mldsa_private_key_path"},
		"post-quantum reads no other key": {func(k *KeysConfig) {
			*k = KeysConfig{CryptoProfile: "cnsa-2.0", MLDSAPrivateKeyPath: "m"}
		}, ""},
		"named default":      {func(k *KeysConfig) { k.CryptoProfile = "classical" }, ""},
		"unknown profile":    {func(k *KeysConfig) { k.CryptoProfile = "cnsa" }, "keys.crypto_profile"},
		"retire without rsa": {func(k *KeysConfig) { k.RetireECKey = true }, "keys.retire_ec_key requires"},
		"missing EC key":     {func(k *KeysConfig) { k.PrivateKeyPath = "" }, "keys.private_key_path is required"},
		"retired needs no EC key": {func(k *KeysConfig) {
			*k = KeysConfig{RetireECKey: true, RSAPrivateKeyPath: "a", RSAPublicKeyPath: "b"}
		}, ""},
	} {
		t.Run(name, func(t *testing.T) {
			cfg := baseValidConfig(t)
			tc.set(&cfg.Keys)
			err := cfg.Validate()
			if tc.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
				t.Fatalf("got %v, want an error containing %q", err, tc.wantErr)
			}
		})
	}
}

// The status_list knobs are documented in zeroid.yaml with `# Env:` lines, so
// they must reach the typed fields. A bool landing as the string "false" is
// truthy-shaped and would publish a list nobody asked for; an int landing as a
// string mis-unmarshals the TTL.
func TestLoadEnvVarsStatusList(t *testing.T) {
	t.Setenv("ZEROID_STATUS_LIST_ENABLED", "true")
	t.Setenv("ZEROID_STATUS_LIST_TTL_SECONDS", "60")
	t.Setenv("ZEROID_STATUS_LIST_URI", "https://id.example.com/oauth2/status-list")

	cfg, err := LoadConfig("")
	if err != nil {
		t.Fatalf("LoadConfig failed: %v", err)
	}
	if !cfg.StatusList.Enabled {
		t.Error("ZEROID_STATUS_LIST_ENABLED=true did not reach status_list.enabled")
	}
	if cfg.StatusList.TTLSeconds != 60 {
		t.Errorf("ZEROID_STATUS_LIST_TTL_SECONDS=60 did not reach status_list.ttl_seconds, got %d", cfg.StatusList.TTLSeconds)
	}
	if got, want := cfg.StatusList.URI, "https://id.example.com/oauth2/status-list"; got != want {
		t.Errorf("ZEROID_STATUS_LIST_URI did not reach status_list.uri, got %q", got)
	}
}

// The claim names a URL, so a deployment that publishes the list under a URI it
// cannot serve is a misconfiguration worth refusing at load rather than
// handing verifiers a dead pointer.
func TestValidateStatusList(t *testing.T) {
	cases := []struct {
		name    string
		cfg     StatusListConfig
		wantErr bool
	}{
		{"off by default", StatusListConfig{}, false},
		{"default uri", StatusListConfig{Enabled: true}, false},
		{"explicit uri", StatusListConfig{Enabled: true, URI: "https://id.example.com/oauth2/status-list"}, false},
		{"ttl too short", StatusListConfig{Enabled: true, TTLSeconds: 5}, true},
		{"ttl too long", StatusListConfig{Enabled: true, TTLSeconds: 90000}, true},
		{"relative uri", StatusListConfig{Enabled: true, URI: "/oauth2/status-list"}, true},
		{"no scheme", StatusListConfig{Enabled: true, URI: "id.example.com/oauth2/status-list"}, true},
		{"bad scheme", StatusListConfig{Enabled: true, URI: "ftp://id.example.com/status-list"}, true},
		{"bad uri while off", StatusListConfig{URI: "/status-list"}, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.cfg.validate("https://id.example.com")
			if tc.wantErr && err == nil {
				t.Fatal("expected an error, got nil")
			}
			if !tc.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
