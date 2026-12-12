package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func base(t *testing.T) Config {
	t.Helper()
	return Config{
		Mode: ModeSyntheticPilot,
		Backend: Backend{
			Binary: "/bin/true", SHA256: "x",
			Workspace: "/tmp/gw-pilot", DBPath: "/tmp/gw-pilot/db",
			SessionID: "s1",
			PilotRoot: "/tmp/gw-pilot",
		},
		Transports: Transports{Stdio: Stdio{Enabled: true}},
		Limits: Limits{
			MaxQueryChars: 300, DefaultLimit: 10, MaxLimit: 25,
			MaxRequestBytes: 8192, MaxResponseBytes: 32768,
			BackendTimeoutMs: 30000, MaxConcurrency: 8,
		},
		Audit:     Audit{Path: "/tmp/gw-pilot/audit/gateway.log"},
		Isolation: Isolation{Backend: "bubblewrap"},
	}
}

func write(t *testing.T, c Config) string {
	t.Helper()
	// Marshal the struct so mutations are honoured; unknown-field tests
	// below append raw JSON after the fact.
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(t.TempDir(), "cfg.json")
	if err := os.WriteFile(p, raw, 0600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestValidConfigLoads(t *testing.T) {
	root := t.TempDir()
	c := base(t)
	c.Backend.Workspace = root
	c.Backend.PilotRoot = root
	c.Backend.DBPath = filepath.Join(root, "src", "db", "mpm.db")
	c.Audit.Path = filepath.Join(root, "audit", "gateway.log")
	if _, err := Load(write(t, c)); err != nil {
		t.Fatalf("valid config refused: %v", err)
	}
}

func TestRefusals(t *testing.T) {
	mk := func(mut func(*Config)) string {
		c := base(t)
		mut(&c)
		return write(t, c)
	}
	cases := []struct {
		name string
		path string
	}{
		{"production workspace", mk(func(c *Config) { c.Backend.Workspace = ProductionWorkspace })},
		{"production subdir", mk(func(c *Config) { c.Backend.Workspace = ProductionWorkspace + "/src" })},
		{"relative workspace", mk(func(c *Config) { c.Backend.Workspace = "pilot" })},
		{"empty sha", mk(func(c *Config) { c.Backend.SHA256 = "" })},
		{"empty session", mk(func(c *Config) { c.Backend.SessionID = "" })},
		{"unknown isolator", mk(func(c *Config) { c.Isolation.Backend = "none" })},
	}
	for _, c := range cases {
		if _, err := Load(c.path); err == nil {
			t.Errorf("%s: expected refusal, got acceptance", c.name)
		}
	}

	// No transports enabled.
	c := base(t)
	c.Transports.Stdio.Enabled = false
	if _, err := Load(write(t, c)); err == nil {
		t.Error("no transports: expected refusal")
	}

	// Unknown fields rejected.
	p := write(t, base(t))
	raw, _ := os.ReadFile(p)
	bad := string(raw[:len(raw)-1]) + `,"extra":1}`
	if err := os.WriteFile(p, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(p); err == nil {
		t.Error("unknown field: expected refusal")
	}
}

func TestHTTPValidation(t *testing.T) {
	root := t.TempDir()
	mk := func(listen, env string, enabled bool) *Config {
		c := base(t)
		c.Backend.Workspace = root
		c.Backend.PilotRoot = root
		c.Backend.DBPath = filepath.Join(root, "src", "db", "mpm.db")
		c.Audit.Path = filepath.Join(root, "audit", "gateway.log")
		c.Transports.HTTP = HTTP{Enabled: enabled, Listen: listen, BearerTokenEnv: env}
		return &c
	}
	if err := mk("0.0.0.0:8080", "TOK", true).Validate(); err == nil {
		t.Error("non-loopback listener: expected refusal")
	}
	if err := mk("example.com:443", "TOK", true).Validate(); err == nil {
		t.Error("hostname listener: expected refusal")
	}
	if err := mk("127.0.0.1:8080", "", true).Validate(); err == nil {
		t.Error("http without bearer env: expected refusal")
	}
	// RCN-002R2: HTTP is deferred; even a loopback+bearer config is refused.
	if err := mk("127.0.0.1:8080", "TOK", true).Validate(); err == nil {
		t.Error("HTTP transport must be refused in the stdio-only pilot")
	}
	if err := mk("[::1]:8080", "TOK", true).Validate(); err == nil {
		t.Error("HTTP transport must be refused in the stdio-only pilot")
	}
}
