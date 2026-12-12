package config

import (
	"os"
	"path/filepath"
	"testing"
)

func liveBase(t *testing.T) Config {
	t.Helper()
	root := t.TempDir()
	auditRoot := t.TempDir()
	c := base(t)
	c.Mode = ModeAuthorisedLive
	c.Backend.Workspace = root
	c.Backend.PilotRoot = root
	c.Backend.DBPath = filepath.Join(root, "src", "db", "mpm.db")
	c.Backend.ExposeAllTools = true
	c.Audit.Path = filepath.Join(auditRoot, "gateway.log")
	c.Audit.Root = auditRoot
	c.Identity = Identity{AgentID: "omega", ProjectID: "cpj-f2fe1ca0fc4475d6", Address: "omega"}
	c.Tunnel = Tunnel{ID: "tunnel_0123456789abcdef0123456789abcdef", ClientExecutable: "/bin/true", ClientSHA256: "abc", CredentialRef: "file:/run/key"}
	configPath := filepath.Join(root, "gateway.json")
	if err := os.WriteFile(configPath, []byte("{}\n"), 0600); err != nil {
		t.Fatal(err)
	}
	c.Managed = Managed{UnitName: "mpm-gateway.service", RuntimeDir: filepath.Join(root, "run"), LogPath: filepath.Join(root, "gateway.log"), ConfigPath: configPath}
	return c
}

func TestSyntheticModeRejectsLiveRoot(t *testing.T) {
	c := base(t)
	c.Backend.Workspace = ProductionWorkspace
	c.Backend.PilotRoot = ProductionWorkspace
	c.Backend.DBPath = filepath.Join(ProductionWorkspace, "src/db/mpm.db")
	if err := c.Validate(); err == nil {
		t.Fatal("synthetic mode accepted the live workspace")
	}
}

func TestLiveModeRejectsWrongRootAndAuditBoundary(t *testing.T) {
	if allowedLiveRoot() != "" {
		t.Skip("managedtest override active; acceptance covered in tagged test")
	}
	c := liveBase(t)
	if err := c.Validate(); err == nil {
		t.Fatal("live mode accepted a non-authoritative root in the accepted build")
	}
	c = liveBase(t)
	c.Backend.PilotRoot = ProductionWorkspace
	c.Backend.Workspace = ProductionWorkspace
	c.Backend.DBPath = filepath.Join(ProductionWorkspace, "src/db/mpm.db")
	c.Audit.Path = filepath.Join(ProductionWorkspace, "audit/gateway.log")
	c.Audit.Root = ProductionWorkspace
	if err := c.Validate(); err == nil {
		t.Fatal("live mode accepted an audit log inside the institutional directory")
	}
}

func TestLiveModeRejectsLiteralCredentialAndMissingInvariant(t *testing.T) {
	c := liveBase(t)
	c.Tunnel.CredentialRef = "sk-literal"
	if err := c.Validate(); err == nil {
		t.Fatal("literal credential reference accepted")
	}
	c = liveBase(t)
	c.Backend.ExposeAllTools = false
	if err := c.Validate(); err == nil {
		t.Fatal("missing tool-exposure invariant accepted")
	}
}

func TestSyntheticModeAuditOutsideRootRefused(t *testing.T) {
	c := base(t)
	root := t.TempDir()
	c.Backend.Workspace = root
	c.Backend.PilotRoot = root
	c.Backend.DBPath = filepath.Join(root, "src/db/mpm.db")
	c.Audit.Path = filepath.Join(t.TempDir(), "gateway.log")
	if err := c.Validate(); err == nil {
		t.Fatal("synthetic mode accepted audit outside pilot root")
	}
}

func TestLiveModeNeedsFixedIdentity(t *testing.T) {
	c := liveBase(t)
	c.Identity.AgentID = "alpha"
	if err := c.Validate(); err == nil {
		t.Fatal("live mode accepted a non-Omega identity")
	}
}

func TestModeIsRequired(t *testing.T) {
	c := base(t)
	c.Mode = ""
	if err := c.Validate(); err == nil {
		t.Fatal("missing mode accepted")
	}
}

func TestCredentialFileModeCheckedByDoctorInput(t *testing.T) {
	p := filepath.Join(t.TempDir(), "key")
	if err := os.WriteFile(p, []byte("x"), 0644); err != nil {
		t.Fatal(err)
	}
	st, _ := os.Stat(p)
	if st.Mode().Perm()&0077 == 0 {
		t.Fatal("expected group/world bits for this control")
	}
}
