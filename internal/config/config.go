// Package config loads and validates the gateway configuration.
//
// There are no silent defaults for anything that selects data: the pilot
// workspace, database path, backend binary, operational mode and fixed
// identity must be explicit absolute paths/values. Validation fails closed.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	ProductionWorkspace = "/home/v/.mpm"
	ModeSyntheticPilot  = "synthetic_pilot"
	ModeAuthorisedLive  = "authorised_live"
)

// Backend selects the pinned MPM backend.
type Backend struct {
	Binary         string `json:"binary"`
	SHA256         string `json:"sha256"`
	Workspace      string `json:"workspace"`
	DBPath         string `json:"db_path"`
	PilotRoot      string `json:"pilot_root"`
	SessionID      string `json:"session_id"`
	ExposeAllTools bool   `json:"expose_all_tools"`
}

// Transports selects which front doors are enabled. Native HTTP is deferred.
type Transports struct {
	Stdio Stdio `json:"stdio"`
	HTTP  HTTP  `json:"http"`
}

type Stdio struct {
	Enabled bool `json:"enabled"`
}

type HTTP struct {
	Enabled        bool   `json:"enabled"`
	Listen         string `json:"listen"`
	BearerTokenEnv string `json:"bearer_token_env"`
}

// Tunnel selects the official OpenAI tunnel client and a credential reference.
// Literal credentials are never stored here.
type Tunnel struct {
	ID               string `json:"id"`
	ClientExecutable string `json:"client_executable"`
	ClientSHA256     string `json:"client_sha256"`
	CredentialRef    string `json:"credential_ref"`
	ProfilePath      string `json:"profile_path"`
	HealthURLFile    string `json:"health_url_file"`
	HealthListen     string `json:"health_listen"`
}

// Identity is the fixed institutional attribution. It is trusted launch
// configuration, never caller input.
type Identity struct {
	AgentID   string `json:"agent_id"`
	ProjectID string `json:"project_id"`
	Address   string `json:"address"`
}

// Managed describes the operator-installed user service and bounded logs.
type Managed struct {
	UnitName     string `json:"unit_name"`
	RuntimeDir   string `json:"runtime_dir"`
	LogPath      string `json:"log_path"`
	ConfigPath   string `json:"config_path,omitempty"`
	ManifestPath string `json:"manifest_path,omitempty"`
	LauncherPath string `json:"launcher_path,omitempty"`
	ServiceSec   int    `json:"service_timeout_sec"`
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

// Audit selects the append-only access log. In live mode Root is the separate
// authorised log boundary outside the institutional data directory.
type Audit struct {
	Path string `json:"path"`
	Root string `json:"root,omitempty"`
}

type Isolation struct {
	Backend string `json:"backend"`
}

// Config is the full gateway configuration.
type Config struct {
	Mode       string     `json:"mode"`
	Backend    Backend    `json:"backend"`
	Tunnel     Tunnel     `json:"tunnel,omitempty"`
	Identity   Identity   `json:"identity,omitempty"`
	Managed    Managed    `json:"managed,omitempty"`
	Operations []string   `json:"permitted_operations,omitempty"`
	Transports Transports `json:"transports"`
	Limits     Limits     `json:"limits"`
	Audit      Audit      `json:"audit"`
	Isolation  Isolation  `json:"isolation"`
}

// IsLive reports whether this configuration selects authorised live mode.
func (c *Config) IsLive() bool { return c != nil && c.Mode == ModeAuthorisedLive }

// Load reads path with strict decoding (unknown fields rejected) and validates.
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

// allowedLiveRoot is overridden only in managedtest builds for disposable
// live-mode fixtures. The accepted binary always requires the authoritative
// production root.
func allowedLiveRoot() string { return liveRootDefault() }

var (
	tunnelIDPattern = regexp.MustCompile(`^tunnel_([a-z0-9]{4}_)?[a-z0-9]{32}$`)
	envNamePattern  = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)
)

// ValidateCredentialRef accepts only explicit reference forms. A bare literal
// is never a valid credential reference, whatever its prefix or characters.
func ValidateCredentialRef(ref string) error {
	switch {
	case strings.HasPrefix(ref, "file:"):
		p := strings.TrimPrefix(ref, "file:")
		if p == "" || !filepath.IsAbs(p) {
			return fmt.Errorf("config: file: credential reference requires an absolute path")
		}
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		if !envNamePattern.MatchString(name) {
			return fmt.Errorf("config: invalid env: credential reference name")
		}
	default:
		return fmt.Errorf("config: credential_ref must be a file: or env: reference (no literals)")
	}
	return nil
}

// ValidateTunnelID enforces the official tunnel identifier grammar and blocks
// YAML injection through newlines or control characters.
func ValidateTunnelID(id string) error {
	if !tunnelIDPattern.MatchString(id) {
		return fmt.Errorf("config: tunnel id must be tunnel_<32 lowercase hex> with optional 4-character namespace")
	}
	return nil
}

// noSymlinkComponents refuses any symlink in path between stop and path. It is
// used for every file bind that can select authoritative data or audit output.
func noSymlinkComponents(path, stop string) error {
	p := filepath.Clean(path)
	root := filepath.Clean(stop)
	for {
		st, err := os.Lstat(p)
		if err == nil && st.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("config: %s must not be a symlink", p)
		}
		if p == root || p == "/" || p == "." {
			return nil
		}
		parent := filepath.Dir(p)
		if parent == p {
			return nil
		}
		p = parent
	}
}

// Validate fails closed on anything that could select the wrong data,
// open the wrong listener, run without a boundary, or mix up modes.
func (c *Config) Validate() error {
	switch c.Mode {
	case ModeSyntheticPilot, ModeAuthorisedLive:
	default:
		return fmt.Errorf("config: mode must be %q or %q (got %q)", ModeSyntheticPilot, ModeAuthorisedLive, c.Mode)
	}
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
	if c.Backend.PilotRoot == "" {
		return fmt.Errorf("config: backend.pilot_root is required (exact authorised root)")
	}
	if c.Backend.SessionID == "" {
		return fmt.Errorf("config: backend.session_id is required (audit attribution)")
	}
	if c.Isolation.Backend != "bubblewrap" {
		return fmt.Errorf("config: isolation.backend must be %q (only verified mechanism)", "bubblewrap")
	}
	if !c.Transports.Stdio.Enabled || c.Transports.HTTP.Enabled {
		return fmt.Errorf("config: stdio must be enabled and HTTP disabled (deferred to RCN-003)")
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
		return fmt.Errorf("config: workspace must equal the exact authorised root (%s != %s)", ws, root)
	}
	wantDB := filepath.Join(root, "src", "db", "mpm.db")
	if c.Backend.DBPath != wantDB {
		return fmt.Errorf("config: db_path must equal the authoritative database %s (got %s)", wantDB, c.Backend.DBPath)
	}
	if err := noSymlinkComponents(c.Backend.DBPath, root); err != nil {
		return err
	}
	for _, suffix := range []string{"-wal", "-shm"} {
		sidecar := c.Backend.DBPath + suffix
		if _, err := os.Lstat(sidecar); err == nil {
			if err := noSymlinkComponents(sidecar, root); err != nil {
				return err
			}
		}
	}
	auditPath, err := filepath.Abs(c.Audit.Path)
	if err != nil {
		return fmt.Errorf("config: resolve audit path: %w", err)
	}
	insideRoot := auditPath == root || strings.HasPrefix(auditPath, root+string(os.PathSeparator))

	if c.Mode == ModeSyntheticPilot {
		if root == ProductionWorkspace || strings.HasPrefix(root, ProductionWorkspace+"/") {
			return fmt.Errorf("config: synthetic pilot root must never be the live workspace (%s)", ProductionWorkspace)
		}
		if !insideRoot {
			return fmt.Errorf("config: synthetic-mode audit.path must be inside the pilot root (%s)", root)
		}
	} else {
		wantRoot := ProductionWorkspace
		if override := allowedLiveRoot(); override != "" {
			wantRoot = override
		}
		if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") != "" && root == "/pilot" {
			wantRoot = "/pilot" // confined worker path inside the outer boundary
		}
		if root != wantRoot {
			return fmt.Errorf("config: live mode requires exact authoritative root %s (got %s)", wantRoot, root)
		}
		if insideRoot {
			return fmt.Errorf("config: live-mode audit.path must be outside the institutional data directory")
		}
		if c.Audit.Root == "" || !filepath.IsAbs(c.Audit.Root) {
			return fmt.Errorf("config: live mode requires an absolute audit.root outside the institutional data directory")
		}
		ar, err := filepath.EvalSymlinks(c.Audit.Root)
		if err != nil {
			return fmt.Errorf("config: resolve audit.root: %w", err)
		}
		if !strings.HasPrefix(auditPath, ar+string(os.PathSeparator)) {
			return fmt.Errorf("config: live-mode audit.path must be inside audit.root (%s)", ar)
		}
		if !c.Backend.ExposeAllTools {
			return fmt.Errorf("config: live mode requires backend.expose_all_tools=true (verified backend invariant)")
		}
		if c.Identity.AgentID != "omega" || c.Identity.ProjectID != "cpj-f2fe1ca0fc4475d6" || c.Identity.Address != "omega" {
			return fmt.Errorf("config: live mode requires fixed identity omega/cpj-f2fe1ca0fc4475d6/omega")
		}
		// The confined worker receives a stripped config; tunnel and service
		// fields are trusted-launcher concerns, never worker inputs.
		if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") == "" {
			if c.Tunnel.ID == "" || c.Tunnel.ClientExecutable == "" || c.Tunnel.ClientSHA256 == "" || c.Tunnel.CredentialRef == "" {
				return fmt.Errorf("config: live mode requires tunnel id, pinned client and credential reference")
			}
			if !strings.HasPrefix(c.Tunnel.CredentialRef, "file:") && !strings.HasPrefix(c.Tunnel.CredentialRef, "env:") {
				return fmt.Errorf("config: tunnel.credential_ref must be a file: or env: reference (no literals)")
			}
			if c.Managed.UnitName == "" || c.Managed.RuntimeDir == "" || c.Managed.LogPath == "" {
				return fmt.Errorf("config: live mode requires managed unit, runtime dir and log path")
			}
		}
	}

	// These checks apply to every operator-facing (non-worker) configuration,
	// independent of mode. The trusted launcher strips tunnel/managed fields
	// from the confined worker config, so an empty tunnel is not an error there.
	if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") == "" {
		if c.Tunnel.ID != "" {
			if err := ValidateTunnelID(c.Tunnel.ID); err != nil {
				return err
			}
		}
		if c.Tunnel.CredentialRef != "" {
			if err := ValidateCredentialRef(c.Tunnel.CredentialRef); err != nil {
				return err
			}
		}
		if c.Managed.UnitName != "" {
			if c.Managed.ConfigPath == "" || !filepath.IsAbs(c.Managed.ConfigPath) {
				return fmt.Errorf("config: managed.config_path must be an absolute canonical path")
			}
			if _, err := os.Stat(c.Managed.ConfigPath); err != nil {
				return fmt.Errorf("config: canonical config %s is not readable: %w", c.Managed.ConfigPath, err)
			}
		}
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
	_ = net.SplitHostPort // HTTP deferred; import retained for compatibility
	return nil
}
