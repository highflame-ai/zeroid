package zeroid

import (
	"runtime/debug"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestFIPSActive(t *testing.T) {
	fips := []debug.BuildSetting{{Key: "GOFIPS140", Value: "v1.26.0"}}
	require.NoError(t, fipsActive(nil, false))
	require.NoError(t, fipsActive(fips, true))
	require.ErrorContains(t, fipsActive(fips, false), "FIPS mode is off")
}
