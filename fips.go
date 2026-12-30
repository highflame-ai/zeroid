package zeroid

import (
	"crypto/fips140"
	"fmt"
	"runtime/debug"

	"github.com/rs/zerolog/log"
)

// checkFIPS refuses to start a binary that was built with a FIPS 140-3 module
// (GOFIPS140) and is running with FIPS mode off, which GODEBUG=fips140=off
// does silently. A binary built without one is not affected.
func checkFIPS() error {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return nil
	}
	if err := fipsActive(info.Settings, fips140.Enabled()); err != nil {
		return err
	}
	if fips140.Enabled() {
		log.Info().Str("module", fips140.Version()).Msg("FIPS 140-3 mode is on")
	}
	return nil
}

func fipsActive(build []debug.BuildSetting, enabled bool) error {
	for _, s := range build {
		if s.Key == "GOFIPS140" && s.Value != "off" && !enabled {
			return fmt.Errorf("this binary was built with the FIPS 140-3 module %s, but FIPS mode is off; remove fips140=off from GODEBUG", s.Value)
		}
	}
	return nil
}
