//go:build managedtest

package config

import (
	"path/filepath"
	"testing"
)

func TestManagedtestLiveFixtureRootAccepted(t *testing.T) {
	root := t.TempDir()
	t.Setenv("MPM_GATEWAY_TEST_LIVE_ROOT", root)
	c := liveBase(t)
	c.Backend.Workspace = root
	c.Backend.PilotRoot = root
	c.Backend.DBPath = filepath.Join(root, "src/db/mpm.db")
	if err := c.Validate(); err != nil {
		t.Fatalf("managedtest live fixture refused: %v", err)
	}
}
