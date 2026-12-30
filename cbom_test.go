package zeroid

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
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
	located := map[string]bool{}
	for _, c := range bom.Components {
		if a := c.Crypto.Algorithm; a != nil && a.Primitive == "signature" {
			listed = append(listed, c.Name)
		}
		for _, o := range c.Evidence.Occurrences {
			require.FileExists(t, o.Location, c.Name)
			located[o.Location] = true
		}
	}

	accepted := slices.Concat(jwtalg.Classical.Algs(), dpop.AllowedAlgorithms(), aauth.SupportedAlgs)
	for i, alg := range accepted {
		if alg == "EdDSA" { // the older JOSE name
			accepted[i] = aauth.AlgEd25519
		}
	}
	slices.Sort(accepted)
	require.ElementsMatch(t, slices.Compact(accepted), listed)

	// Every file that hashes is listed as well.
	hashes := regexp.MustCompile(`"(crypto/(hmac|md5|sha\d+)|golang\.org/x/crypto/[^"]+)"`)
	for _, dir := range []string{"domain", "internal", "pkg"} {
		require.NoError(t, filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
			if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
				return err
			}
			src, err := os.ReadFile(path)
			if hashes.Match(src) && !located[filepath.ToSlash(path)] {
				t.Errorf("%s uses %s: add it to docs/cbom.cdx.json", path, hashes.Find(src))
			}
			return err
		}))
	}
}
