package agentprovider

// The person server client: discovery of its revocation_endpoint, and the
// signed revocation request (protocol draft, "Token Revocation").

import (
	"bytes"
	"context"
	"encoding/json/jsontext"
	"encoding/json/v2"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/attestation"
)

// maxPSPollWait bounds how long one revocation waits on a 202 before it is
// left for a later pass (re-sending is idempotent at the person server).
const maxPSPollWait = 30 * time.Second

// errPSRetry marks a revocation with no terminal outcome yet: retried later.
type errPSRetry struct {
	err        error
	retryAfter time.Duration
}

func (e *errPSRetry) Error() string { return e.err.Error() }
func (e *errPSRetry) Unwrap() error { return e.err }

// classifyTransport makes a request that the SSRF guard refused terminal
// (no retry reaches a private address), and leaves anything else to retry.
func classifyTransport(err error) (string, error) {
	if errors.Is(err, attestation.ErrPrivateAttestationEndpoint) {
		return psOutcomeRejected, err
	}
	var retry *errPSRetry
	if errors.As(err, &retry) {
		return "", err
	}
	return "", &errPSRetry{err: err}
}

// revokeAtPersonServer posts the revocation to endpoint, signed as this
// Agent Provider. It returns a terminal outcome, or an *errPSRetry.
func (p *Server) revokeAtPersonServer(ctx context.Context, endpoint string, r pendingPSRevocation) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, maxPSPollWait+15*time.Second)
	defer cancel()
	endpointURL, err := url.Parse(endpoint)
	if err != nil {
		return psOutcomeRejected, err
	}
	body, _ := json.Marshal(map[string]any{"jti": r.JTI, "exp": r.ExpiresAt.Unix()})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(body))
	if err != nil {
		return psOutcomeRejected, err
	}
	req.Header.Set("Content-Type", "application/json")
	if err := p.key.signAsServer(req, body, p.cfg.Issuer, p.now()); err != nil {
		return "", &errPSRetry{err: err}
	}
	res, err := p.revocationClient.Do(req)
	if err != nil {
		return classifyTransport(fmt.Errorf("revocation request: %w", err))
	}
	deadline := time.Now().Add(maxPSPollWait)
	for res.StatusCode == http.StatusAccepted {
		// Deferred: poll the pending URL with signed GETs under the same
		// identity until the cascade has a terminal outcome.
		loc, wait := res.Header.Get("Location"), retryAfter(res)
		drain(res)
		// The pending URL is polled only on the endpoint's own origin: a
		// signed request goes nowhere else on a person server's say-so.
		pending, err := endpointURL.Parse(loc)
		if err != nil || loc == "" || pending.Scheme != "https" || pending.Host != endpointURL.Host {
			return "", &errPSRetry{err: fmt.Errorf("a 202 whose Location %q is not on the revocation endpoint's origin", loc)}
		}
		if wait <= 0 {
			wait = time.Second
		}
		if time.Now().Add(wait).After(deadline) {
			return "", &errPSRetry{err: errors.New("the person server is still revoking; sent again later"), retryAfter: wait}
		}
		select {
		case <-ctx.Done():
			return "", &errPSRetry{err: ctx.Err()}
		case <-time.After(wait):
		}
		poll, _ := http.NewRequestWithContext(ctx, http.MethodGet, pending.String(), nil)
		if err := p.key.signAsServer(poll, nil, p.cfg.Issuer, p.now()); err != nil {
			return "", &errPSRetry{err: err}
		}
		if res, err = p.revocationClient.Do(poll); err != nil {
			return classifyTransport(fmt.Errorf("polling the revocation: %w", err))
		}
	}
	defer drain(res)
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 64<<10))
	var problem struct {
		Error  string `json:"error"`
		Detail string `json:"detail"`
	}
	_ = json.Unmarshal(raw, &problem)
	switch {
	case res.StatusCode == http.StatusOK:
		// A non-empty body it cannot parse as a JSON object is read as
		// revocation_unavailable (AAuth 1.0 "Revocation Response"); a
		// repeat is idempotent, so it is retried.
		var obj map[string]jsontext.Value
		if len(bytes.TrimSpace(raw)) > 0 && (json.Unmarshal(raw, &obj) != nil || obj == nil) {
			return "", &errPSRetry{err: errors.New("a 200 whose body is not a JSON object: revocation_unavailable")}
		}
		return psOutcomeRevoked, nil
	case res.StatusCode == http.StatusForbidden && problem.Error == "unsupported_iss":
		return psOutcomeUnsupported, fmt.Errorf("the person server does not take revocations from this Agent Provider: %s", problem.Detail)
	case res.StatusCode == http.StatusBadRequest:
		// invalid_request: the request itself is malformed; resending it
		// changes nothing.
		return psOutcomeRejected, fmt.Errorf("status %d %s: %s", res.StatusCode, problem.Error, problem.Detail)
	default:
		// Anything else may pass: 401 (a stale copy of our keys), 404 or 403
		// from a deploy or a proxy, 408, 429, 5xx. Retried until the token
		// expires, which bounds it.
		return "", &errPSRetry{err: fmt.Errorf("status %d %s: %s", res.StatusCode, problem.Error, problem.Detail), retryAfter: retryAfter(res)}
	}
}

// psRevocationEndpoint reads the person server's metadata document and
// returns its revocation_endpoint ("" when it publishes none). The document's
// issuer must equal the person server's identifier byte for byte.
func (p *Server) psRevocationEndpoint(ctx context.Context, ps string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, ps+"/.well-known/"+aauth.PersonMetadataDWK, nil)
	if err != nil {
		return "", err
	}
	res, err := p.revocationClient.Do(req)
	if err != nil {
		return "", &errPSRetry{err: fmt.Errorf("person server metadata: %w", err)}
	}
	defer drain(res)
	if res.StatusCode != http.StatusOK {
		return "", &errPSRetry{err: fmt.Errorf("person server metadata: status %d", res.StatusCode)}
	}
	var md struct {
		Issuer             string `json:"issuer"`
		RevocationEndpoint string `json:"revocation_endpoint"`
	}
	if err := json.UnmarshalRead(io.LimitReader(res.Body, 64<<10), &md); err != nil {
		return "", &errPSRetry{err: fmt.Errorf("person server metadata: %w", err)}
	}
	switch {
	case md.Issuer == "":
		return "", &errPSRetry{err: errors.New("person server metadata: issuer_missing")}
	case md.Issuer != ps:
		return "", &errPSRetry{err: fmt.Errorf("person server metadata: issuer_mismatch (%q)", md.Issuer)}
	case md.RevocationEndpoint == "":
		return "", nil
	}
	u, err := url.Parse(md.RevocationEndpoint)
	// AAuth 1.0 "Endpoint and Other URLs": https, no query or fragment.
	if err != nil || u.Scheme != "https" || u.Host == "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", &errPSRetry{err: fmt.Errorf("person server revocation_endpoint %q is not an https URL without query or fragment", md.RevocationEndpoint)}
	}
	return md.RevocationEndpoint, nil
}

func retryAfter(res *http.Response) time.Duration {
	if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 {
		return min(time.Duration(s)*time.Second, 10*time.Minute)
	}
	return 0
}

func drain(res *http.Response) {
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	_ = res.Body.Close()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
