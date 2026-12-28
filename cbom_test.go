package zeroid

import (
	"encoding/json"
	"os"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/highflame-ai/zeroid/internal/aauth"
	"github.com/highflame-ai/zeroid/internal/jwtalg"
	"github.com/highflame-ai/zeroid/pkg/dpop"
)

// docs/cbom.cdx.json is written by hand. This keeps it from falling behind the
// signature algorithms the server accepts, or pointing at files that moved.
func TestCBOMIsCurrent(t *testing.T) {
	raw, err := os.ReadFile("docs/cbom.cdx.json")
	require.NoError(t, err)
	var bom struct {
		Components []struct {
			Name     string `json:"name"`
			Evidence struct {
				Occurrences []struct {
					Location string `json:"location"`
				} `json:"occurrences"`
			} `json:"evidence"`
			Crypto struct {
				Algorithm *struct {
					Primitive string `json:"primitive"`
				} `json:"algorithmProperties"`
			} `json:"cryptoProperties"`
		} `json:"components"`
	}
	require.NoError(t, json.Unmarshal(raw, &bom))

	var listed []string
	for _, c := range bom.Components {
		if a := c.Crypto.Algorithm; a != nil && a.Primitive == "signature" {
			listed = append(listed, c.Name)
		}
		for _, o := range c.Evidence.Occurrences {
			require.FileExists(t, o.Location, c.Name)
		}
	}

	accepted := slices.Concat(jwtalg.AssertionAlgs(false), dpop.AllowedAlgorithms(), aauth.SupportedAlgs)
	for i, alg := range accepted {
		if alg == "EdDSA" { // the older JOSE name
			accepted[i] = aauth.AlgEd25519
		}
	}
	slices.Sort(accepted)
	require.ElementsMatch(t, slices.Compact(accepted), listed)
}
