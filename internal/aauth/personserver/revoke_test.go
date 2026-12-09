package personserver

import (
	"net/http"
	"testing"

	"github.com/highflame-ai/zeroid/internal/aauth"
)

// signerID reads the signer under the label the verifier picks: "sig", or
// the only signature, whatever its label.
func TestSignerID(t *testing.T) {
	const ap = "https://ap.example"
	for _, label := range []string{"sig", "req"} {
		r, _ := http.NewRequest(http.MethodPost, "https://ps.example/ps/revoke", nil)
		r.Header.Set(aauth.HeaderSignatureInput, label+`=("@method");created=1`)
		r.Header.Set(aauth.HeaderSignatureKey, label+`=jwks_uri;id="`+ap+`";dwk="aauth-agent.json";kid="k"`)
		if got := signerID(r); got != ap {
			t.Errorf("label %s: signer %q, want %q", label, got, ap)
		}
	}
}
