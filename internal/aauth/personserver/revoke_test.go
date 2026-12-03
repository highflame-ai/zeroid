package personserver

import (
	"net/http"
	"testing"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// signerID reads the signer under the label the verifier picks: "sig", or
// the only signature, whatever its label.
func TestSignerID(t *testing.T) {
	for label, want := range map[string]string{"sig": "https://ap.example", "req": "https://ap.example"} {
		r, _ := http.NewRequest(http.MethodPost, "https://ps.example/ps/revoke", nil)
		r.Header.Set(aauth.HeaderSignatureInput, label+`=("@method");created=1`)
		r.Header.Set(aauth.HeaderSignatureKey, label+`=jwks_uri;id="https://ap.example";dwk="aauth-agent.json";kid="k"`)
		if got := signerID(r); got != want {
			t.Errorf("label %s: signer %q, want %q", label, got, want)
		}
	}
	r, _ := http.NewRequest(http.MethodPost, "https://ps.example/ps/revoke", nil)
	r.Header.Set(aauth.HeaderSignatureInput, `a=("@method");created=1, b=("@method");created=1`)
	r.Header.Set(aauth.HeaderSignatureKey, `a=jwks_uri;id="https://ap.example"`)
	if got := signerID(r); got != "" {
		t.Errorf("two signatures, neither sig: signer %q, want none", got)
	}
}
