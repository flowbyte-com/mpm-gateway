//go:build managedtest

package config

import "os"

// liveRootDefault permits disposable live-mode fixtures only in a build-tagged
// test binary. The accepted binary cannot use an override.
func liveRootDefault() string { return os.Getenv("MPM_GATEWAY_TEST_LIVE_ROOT") }
