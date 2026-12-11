// Package config loads and validates the gateway configuration.
//
// There are no silent defaults for anything that selects data: the pilot
// workspace, database path, and backend binary must be explicit absolute
// paths. Validation fails closed.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strings"
)

const ProductionWorkspace = "/home/v/.mpm"

// Backend selects the pinned MPM backend.
type Backend struct {
	Binary    string `json:"binary"`
	SHA256    string `json:"sha256"`
	Workspace string `json:"workspace"`
	DBPath    string `json:"db_path"`
	PilotRoot string `json:"pilot_root"`
	SessionID string `json:"session_id"`
}

// Transports selects which front doors are enabled.
type Transports struct {
	Stdio Stdio `json:"stdio"`
	HTTP  HTTP  `json:"http"`
}

// Stdio is the local-process transport (local trust, like mpm-mcp).
type Stdio struct {
	Enabled bool `json:"enabled"`
}

// HTTP is the loopback Streamable-HTTP transport. Requires an explicit
// bearer token reference and a loopback listen address.
type HTTP struct {
	Enabled        bool   `json:"enabled"`
	Listen         string `json:"listen"`
	BearerTokenEnv string `json:"bearer_token_env"`
}

// Limits bounds every request, response, and backend call.
type Limits struct {
	MaxQueryChars    int `json:"max_query_chars"`
	DefaultLimit     int `json:"default_limit"`
	MaxLimit         int `json:"max_limit"`
	MaxRequestBytes  int `json:"max_request_bytes"`
	MaxResponseBytes int `json:"max_response_bytes"`
	BackendTimeoutMs int `json:"backend_timeout_ms"`
	MaxConcurrency   int `json:"max_concurrency"`
}

// Audit selects the append-only access log.
type Audit struct {
	Path string `json:"path"`
}

// Isolation selects the OS boundary mechanism.
type Isolation struct {
	Backend string `json:"backend"`
}

// Config is the full gateway configuration.
type Config struct {
	Backend    Backend    `json:"backend"`
	Transports Transports `json:"transports"`
	Limits     Limits     `json:"limits"`
	Audit      Audit      `json:"audit"`
	Isolation  Isolation  `json:"isolation"`
}

// Load reads path with strict decoding (unknown fields rejected) and
// validates. It returns the config and its canonical absolute path.
func Load(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	var c Config
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}
	if err := c.Validate(); err != nil {
		return nil, err
	}
	return &c, nil
}

// Validate fails closed on anything that could select the wrong data,
// open the wrong listener, or run without a boundary.
func (c *Config) Validate() error {
	for name, p := range map[string]string{
		"backend.binary":    c.Backend.Binary,
		"backend.workspace": c.Backend.Workspace,
		"backend.db_path":   c.Backend.DBPath,
		"audit.path":        c.Audit.Path,
	} {
		if p == "" {
			return fmt.Errorf("config: %s is required (no silent defaults)", name)
		}
		if !filepath.IsAbs(p) {
			return fmt.Errorf("config: %s must be absolute, got %q", name, p)
		}
	}
	if c.Backend.SHA256 == "" {
		return fmt.Errorf("config: backend.sha256 is required (pinned backend identity)")
	}
	// R5: positive authorisation of an exact disposable pilot root.
	if c.Backend.PilotRoot == "" {
		return fmt.Errorf("config: backend.pilot_root is required (exact authorised pilot root)")
	}
	root, err := filepath.EvalSymlinks(c.Backend.PilotRoot)
	if err != nil {
		return fmt.Errorf("config: resolve pilot_root: %w", err)
	}
	ws, err := filepath.EvalSymlinks(c.Backend.Workspace)
	if err != nil {
		return fmt.Errorf("config: resolve workspace: %w", err)
	}
	if ws != root {
		return fmt.Errorf("config: workspace must equal the exact authorised pilot root (%s != %s)", ws, root)
	}
	if root == ProductionWorkspace || strings.HasPrefix(root, ProductionWorkspace+"/") {
		return fmt.Errorf("config: pilot_root must never be the production workspace (%s)", ProductionWorkspace)
	}
	wantDB := filepath.Join(root, "src", "db", "mpm.db")
	if c.Backend.DBPath != wantDB {
		return fmt.Errorf("config: db_path must equal the pilot database %s (got %s)", wantDB, c.Backend.DBPath)
	}
	// R3: audit destination must be inside the authorised pilot root.
	auditPath, err := filepath.Abs(c.Audit.Path)
	if err != nil {
		return fmt.Errorf("config: resolve audit path: %w", err)
	}
	if auditPath != root && !strings.HasPrefix(auditPath, root+string(os.PathSeparator)) {
		return fmt.Errorf("config: audit.path must be inside the authorised pilot root (%s)", root)
	}
	if c.Backend.SessionID == "" {
		return fmt.Errorf("config: backend.session_id is required (audit attribution)")
	}
	if !c.Transports.Stdio.Enabled && !c.Transports.HTTP.Enabled {
		return fmt.Errorf("config: at least one transport must be enabled")
	}
	if c.Transports.HTTP.Enabled {
		return fmt.Errorf("config: HTTP transport is deferred to RCN-003; stdio is the sole operational transport")
	}
	if false {
		host, _, err := net.SplitHostPort(c.Transports.HTTP.Listen)
		if err != nil {
			return fmt.Errorf("config: http.listen %q is not host:port: %w", c.Transports.HTTP.Listen, err)
		}
		ip := net.ParseIP(host)
		if ip == nil || !ip.IsLoopback() {
			return fmt.Errorf("config: http.listen must be loopback (127.x or ::1), got %q — refusing non-loopback listener", host)
		}
		if c.Transports.HTTP.BearerTokenEnv == "" {
			return fmt.Errorf("config: http.bearer_token_env is required when HTTP is enabled (no unauthenticated HTTP)")
		}
	}
	if c.Isolation.Backend != "bubblewrap" {
		return fmt.Errorf("config: isolation.backend must be %q (only verified mechanism)", "bubblewrap")
	}
	l := c.Limits
	if l.MaxQueryChars <= 0 || l.MaxQueryChars > 2000 {
		return fmt.Errorf("config: limits.max_query_chars out of range (1..2000)")
	}
	if l.DefaultLimit <= 0 || l.MaxLimit <= 0 || l.DefaultLimit > l.MaxLimit || l.MaxLimit > 50 {
		return fmt.Errorf("config: limits.default_limit/max_limit out of range (1..50, default<=max)")
	}
	if l.MaxRequestBytes <= 0 || l.MaxRequestBytes > 65536 {
		return fmt.Errorf("config: limits.max_request_bytes out of range (1..65536)")
	}
	if l.MaxResponseBytes <= 0 || l.MaxResponseBytes > 262144 {
		return fmt.Errorf("config: limits.max_response_bytes out of range (1..262144)")
	}
	if l.BackendTimeoutMs <= 0 || l.BackendTimeoutMs > 110000 {
		return fmt.Errorf("config: limits.backend_timeout_ms out of range (1..110000)")
	}
	if l.MaxConcurrency <= 0 || l.MaxConcurrency > 32 {
		return fmt.Errorf("config: limits.max_concurrency out of range (1..32)")
	}
	return nil
}
