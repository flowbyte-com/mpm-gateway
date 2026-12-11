// Package managed implements the operator-facing gateway management surface.
//
// The gateway owns configuration, mode selection, tunnel integration and
// service control. The MPM CLI only delegates to these verbs through a sibling
// binary. No literal credential is ever stored in configuration, argv, logs,
// audit records or institutional knowledge.
package managed

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/flowbyte-com/mpm-gateway/internal/backend"
	"github.com/flowbyte-com/mpm-gateway/internal/config"
)

// SetupOptions carries the operator-supplied inputs for `setup`.
type SetupOptions struct {
	ConfigPath      string
	Mode            string
	PilotRoot       string
	BackendBinary   string
	BackendSHA256   string
	BackendDBPath   string
	BackendSession  string
	ExposeAllTools  bool
	TunnelID        string
	TunnelClient    string
	TunnelClientSHA string
	CredentialRef   string
	ManifestPath    string
	SandboxConfig   string
	LauncherPath    string
	UnitName        string
	RuntimeDir      string
	LogPath         string
	AuditPath       string
	AuditRoot       string
}

// Setup writes a strict 0600 configuration. It never writes credential values.
func Setup(o SetupOptions) error {
	if o.ConfigPath == "" || !filepath.IsAbs(o.ConfigPath) {
		return fmt.Errorf("setup: absolute --config required")
	}
	if strings.Contains(o.CredentialRef, "sk-") || strings.Contains(o.CredentialRef, "=") && !strings.HasPrefix(o.CredentialRef, "env:") && !strings.HasPrefix(o.CredentialRef, "file:") {
		return fmt.Errorf("setup: credential_ref must be a file: or env: reference, not a literal")
	}
	if o.Mode != config.ModeSyntheticPilot && o.Mode != config.ModeAuthorisedLive {
		return fmt.Errorf("setup: mode must be %s or %s", config.ModeSyntheticPilot, config.ModeAuthorisedLive)
	}
	cfg := config.Config{
		Mode: o.Mode,
		Backend: config.Backend{
			Binary: o.BackendBinary, SHA256: o.BackendSHA256,
			Workspace: o.PilotRoot, DBPath: o.BackendDBPath, PilotRoot: o.PilotRoot,
			SessionID: o.BackendSession, ExposeAllTools: o.ExposeAllTools,
		},
		Tunnel: config.Tunnel{
			ID: o.TunnelID, ClientExecutable: o.TunnelClient, ClientSHA256: o.TunnelClientSHA,
			CredentialRef: o.CredentialRef, HealthURLFile: filepath.Join(o.RuntimeDir, "health-url"),
			HealthListen: "127.0.0.1:0",
		},
		Identity: config.Identity{AgentID: "omega", ProjectID: "cpj-f2fe1ca0fc4475d6", Address: "omega"},
		Managed: config.Managed{
			UnitName: o.UnitName, RuntimeDir: o.RuntimeDir, LogPath: o.LogPath,
			ManifestPath: o.ManifestPath, LauncherPath: o.LauncherPath, ServiceSec: 30,
		},
		Operations: []string{
			"omega_get_context", "omega_search_memories", "omega_get_memory",
			"omega_search_decisions", "omega_get_decision", "omega_search_lessons",
			"omega_list_theories", "omega_get_theory", "omega_list_evidence",
			"omega_search_references", "omega_get_reference", "omega_list_work",
			"omega_get_work", "omega_assignment_inbox", "omega_assignment_show",
			"omega_handoff_list", "omega_handoff_read", "omega_resolve_pointer",
		},
		Transports: config.Transports{Stdio: config.Stdio{Enabled: true}, HTTP: config.HTTP{Enabled: false}},
		Limits: config.Limits{
			MaxQueryChars: 300, DefaultLimit: 10, MaxLimit: 25,
			MaxRequestBytes: 8192, MaxResponseBytes: 32768,
			BackendTimeoutMs: 30000, MaxConcurrency: 8,
		},
		Audit:     config.Audit{Path: o.AuditPath, Root: o.AuditRoot},
		Isolation: config.Isolation{Backend: "bubblewrap"},
	}
	if o.Mode == config.ModeSyntheticPilot && o.PilotRoot != "" {
		cfg.Tunnel.ProfilePath = filepath.Join(o.RuntimeDir, "tunnel-profile.yaml")
	}
	raw, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(o.ConfigPath), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(o.ConfigPath, append(raw, '\n'), 0600); err != nil {
		return err
	}
	return os.Chmod(o.ConfigPath, 0600)
}

// View returns a sanitised configuration view: references only, never values.
func View(cfg *config.Config) map[string]interface{} {
	if cfg == nil {
		return map[string]interface{}{"error": "config unavailable"}
	}
	return map[string]interface{}{
		"mode": cfg.Mode,
		"backend": map[string]interface{}{
			"binary": cfg.Backend.Binary, "sha256": cfg.Backend.SHA256,
			"workspace": cfg.Backend.Workspace, "db_path": cfg.Backend.DBPath,
			"pilot_root": cfg.Backend.PilotRoot, "session_id": cfg.Backend.SessionID,
			"expose_all_tools": cfg.Backend.ExposeAllTools,
		},
		"tunnel": map[string]interface{}{
			"id": cfg.Tunnel.ID, "client_executable": cfg.Tunnel.ClientExecutable,
			"client_sha256": cfg.Tunnel.ClientSHA256, "credential_ref": cfg.Tunnel.CredentialRef,
		},
		"identity":   cfg.Identity,
		"operations": cfg.Operations,
		"audit":      map[string]interface{}{"path": cfg.Audit.Path, "root": cfg.Audit.Root},
		"isolation":  cfg.Isolation.Backend,
	}
}

// Check is one doctor result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Doctor verifies configuration identity and operational invariants. It never
// prints or logs credential values.
func Doctor(cfg *config.Config) []Check {
	out := []Check{}
	add := func(n, s, d string) { out = append(out, Check{n, s, d}) }
	if cfg == nil {
		add("config", "FAIL", "not loaded")
		return out
	}
	add("mode", "PASS", cfg.Mode)
	if cfg.Backend.ExposeAllTools {
		add("backend.tool_exposure", "PASS", "MPM_EXPOSE_ALL_TOOLS required invariant enabled")
	} else {
		add("backend.tool_exposure", "FAIL", "backend.expose_all_tools is false; expanded read surface unavailable")
	}
	sum, err := backend.Digest(cfg.Backend.Binary)
	if err != nil || sum != cfg.Backend.SHA256 {
		add("backend.digest", "FAIL", fmt.Sprintf("expected %s, found %s (%v)", cfg.Backend.SHA256, sum, err))
	} else {
		add("backend.digest", "PASS", "pinned backend digest matches")
	}
	if cfg.Tunnel.ClientExecutable != "" && cfg.Tunnel.ClientSHA256 != "" {
		csum, cerr := backend.Digest(cfg.Tunnel.ClientExecutable)
		if cerr != nil || csum != cfg.Tunnel.ClientSHA256 {
			add("tunnel_client.digest", "FAIL", fmt.Sprintf("expected %s, found %s (%v)", cfg.Tunnel.ClientSHA256, csum, cerr))
		} else {
			add("tunnel_client.digest", "PASS", "pinned tunnel-client digest matches")
		}
	}
	if strings.HasPrefix(cfg.Tunnel.CredentialRef, "file:") {
		p := strings.TrimPrefix(cfg.Tunnel.CredentialRef, "file:")
		if st, err := os.Stat(p); err != nil || st.Mode().Perm()&0077 != 0 {
			add("credential_ref", "FAIL", "file reference missing or group/world accessible")
		} else {
			add("credential_ref", "PASS", "0600 private credential file")
		}
	} else if strings.HasPrefix(cfg.Tunnel.CredentialRef, "env:") {
		add("credential_ref", "PASS", "environment reference")
	} else {
		add("credential_ref", "FAIL", "credential_ref must be file: or env:")
	}
	if cfg.Managed.UnitName == "" {
		add("service.unit", "FAIL", "unit name required")
	} else {
		add("service.unit", "PASS", cfg.Managed.UnitName)
	}
	if cfg.Audit.Path == "" {
		add("audit.path", "FAIL", "audit path required")
	} else {
		add("audit.path", "PASS", "metadata-only audit configured")
	}
	return out
}

// UnitText renders the operator-installed systemd user unit. The unit runs the
// gateway tunnel supervisor; installation does not enable it.
func UnitText(cfg *config.Config) string {
	exe, _ := os.Executable()
	timeout := cfg.Managed.ServiceSec
	if timeout <= 0 {
		timeout = 30
	}
	return fmt.Sprintf(`[Unit]
Description=MPM Gateway (OpenAI tunnel, fixed Omega identity)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s _tunnel-run --config %s
Restart=always
RestartSec=2
TimeoutStartSec=%ds
TimeoutStopSec=%ds
NoNewPrivileges=true

[Install]
WantedBy=default.target
`, shellQuote(exe), shellQuote(configPathOf(cfg)), timeout, timeout)
}

func configPathOf(cfg *config.Config) string {
	if cfg == nil {
		return ""
	}
	if cfg.Managed.RuntimeDir != "" {
		return filepath.Join(cfg.Managed.RuntimeDir, "gateway.json")
	}
	return "/etc/mpm-gateway/gateway.json"
}

func shellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// WriteUnit installs the unit into ~/.config/systemd/user (operator action).
func WriteUnit(cfg *config.Config) error {
	if cfg == nil || cfg.Managed.UnitName == "" {
		return fmt.Errorf("unit: missing managed config")
	}
	if !regexp.MustCompile(`^[a-zA-Z0-9@_.-]+$`).MatchString(cfg.Managed.UnitName) {
		return fmt.Errorf("unit: invalid unit name")
	}
	base, err := os.UserConfigDir()
	if err != nil {
		return err
	}
	dir := filepath.Join(base, "systemd", "user")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	p := filepath.Join(dir, cfg.Managed.UnitName)
	if err := os.WriteFile(p, []byte(UnitText(cfg)), 0600); err != nil {
		return err
	}
	return os.Chmod(p, 0600)
}

// credential resolves the operator reference without ever writing the value.
func credential(cfg *config.Config) (string, error) {
	ref := cfg.Tunnel.CredentialRef
	switch {
	case strings.HasPrefix(ref, "file:"):
		b, err := os.ReadFile(strings.TrimPrefix(ref, "file:"))
		if err != nil {
			return "", fmt.Errorf("credential file: %w", err)
		}
		v := strings.TrimSpace(string(b))
		if v == "" {
			return "", fmt.Errorf("credential file empty")
		}
		return v, nil
	case strings.HasPrefix(ref, "env:"):
		name := strings.TrimPrefix(ref, "env:")
		if name == "CONTROL_PLANE_API_KEY" {
			if v := os.Getenv("OPENAI_TUNNEL_API_KEY"); v != "" {
				return v, nil
			}
		}
		v := os.Getenv(name)
		if v == "" {
			return "", fmt.Errorf("credential environment %s is not set", name)
		}
		return v, nil
	default:
		return "", fmt.Errorf("invalid credential reference")
	}
}

// WriteProfile generates a private tunnel-client profile using references only.
func WriteProfile(cfg *config.Config) (string, error) {
	if cfg == nil || cfg.Tunnel.ID == "" {
		return "", fmt.Errorf("profile: tunnel id required")
	}
	v, err := credential(cfg)
	if err != nil {
		return "", err
	}
	_ = v // value is passed only through the child environment
	dir := cfg.Managed.RuntimeDir
	if dir == "" {
		return "", fmt.Errorf("profile: runtime dir required")
	}
	if err := os.MkdirAll(dir, 0700); err != nil {
		return "", err
	}
	p := cfg.Tunnel.ProfilePath
	if p == "" {
		p = filepath.Join(dir, "tunnel-profile.yaml")
	}
	exe, _ := os.Executable()
	manifest := cfg.Managed.ManifestPath
	sandboxCfg := configPathOf(cfg)
	profile := fmt.Sprintf(`config_version: 1
control_plane:
  tunnel_id: %s
  api_key: env:CONTROL_PLANE_API_KEY
  exit_on_required_upgrade: true
health:
  listen_addr: %s
  url_file: %s
log:
  level: info
  format: json
process:
  pid_file: %s
mcp:
  commands:
    - channel: main
      command: %s _tunnel-mcp --config %s --manifest %s
  stdio_failure_policy: exit
`, cfg.Tunnel.ID, cfg.Tunnel.HealthListen, cfg.Tunnel.HealthURLFile,
		filepath.Join(dir, "tunnel-client.pid"), shellQuote(exe), shellQuote(sandboxCfg), shellQuote(manifest))
	if err := os.WriteFile(p, []byte(profile), 0600); err != nil {
		return "", err
	}
	return p, nil
}

// RunTunnel is the service entrypoint: the credential exists only in this
// process environment and is passed to the official tunnel client.
func RunTunnel(cfg *config.Config) error {
	p, err := WriteProfile(cfg)
	if err != nil {
		return err
	}
	v, err := credential(cfg)
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(30)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, cfg.Tunnel.ClientExecutable, "run", "--profile-file", p)
	cmd.Env = append(os.Environ(), "CONTROL_PLANE_API_KEY="+v, "OPENAI_TUNNEL_API_KEY=")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// TunnelMCP is the child command given to tunnel-client. It removes all
// credential variables before invoking the trusted launcher, so neither the
// gateway nor the backend can inherit them.
func TunnelMCP(sandboxCfg, manifest, launcher string) error {
	clean := []string{}
	for _, kv := range os.Environ() {
		k := strings.SplitN(kv, "=", 2)[0]
		switch k {
		case "CONTROL_PLANE_API_KEY", "OPENAI_TUNNEL_API_KEY", "OPENAI_ADMIN_KEY", "OPENAI_API_KEY":
			continue
		}
		clean = append(clean, kv)
	}
	if launcher == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		launcher = filepath.Join(filepath.Dir(exe), "scripts", "launch-sandbox.py")
	}
	cmd := exec.Command("python3", launcher, "--manifest", manifest, "--config", sandboxCfg)
	cmd.Env = clean
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// Smoke performs one end-to-end MCP retrieval through the launcher before
// readiness is declared. It is synthetic-only in this assignment.
func Smoke(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("smoke: config unavailable")
	}
	manifest := cfg.Managed.ManifestPath
	if manifest == "" {
		manifest = filepath.Join(cfg.Backend.PilotRoot, "launch-manifest.json")
	}
	launcher := cfg.Managed.LauncherPath
	if launcher == "" {
		exe, _ := os.Executable()
		launcher = filepath.Join(filepath.Dir(exe), "scripts", "launch-sandbox.py")
	}
	argv := []string{"python3", launcher, "--manifest", manifest, "--config", configPathOf(cfg)}
	c, err := client.NewStdioMCPClient(argv[0], []string{}, argv[1:]...)
	if err != nil {
		return fmt.Errorf("smoke: spawn: %w", err)
	}
	defer func() { _ = c.Close() }()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	init := mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: "2025-06-18", Capabilities: mcp.ClientCapabilities{},
		ClientInfo: mcp.Implementation{Name: "rcn003b1-smoke", Version: "1"},
	}}
	if _, err := c.Initialize(ctx, init); err != nil {
		return fmt.Errorf("smoke: initialize: %w", err)
	}
	tools, err := c.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil || len(tools.Tools) == 0 {
		return fmt.Errorf("smoke: tools/list failed: %v", err)
	}
	res, err := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "omega_search_memories", Arguments: map[string]interface{}{"query": "smoke"},
	}})
	if err != nil {
		return fmt.Errorf("smoke: call: %w", err)
	}
	if res == nil || res.IsError {
		return fmt.Errorf("smoke: retrieval did not succeed")
	}
	return nil
}

// serviceCommand runs a bounded systemctl --user command.
func serviceCommand(cfg *config.Config, args ...string) (string, error) {
	if cfg == nil || cfg.Managed.UnitName == "" {
		return "", fmt.Errorf("service: missing unit")
	}
	sec := cfg.Managed.ServiceSec
	if sec <= 0 {
		sec = 30
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(sec)*time.Second)
	defer cancel()
	full := append([]string{"--user"}, args...)
	full = append(full, cfg.Managed.UnitName)
	cmd := exec.CommandContext(ctx, "systemctl", full...)
	out, err := cmd.CombinedOutput()
	return strings.TrimSpace(string(out)), err
}

// Start enforces single instance and then starts the service.
func Start(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("start: config unavailable")
	}
	if err := os.MkdirAll(cfg.Managed.RuntimeDir, 0700); err != nil {
		return err
	}
	pidPath := filepath.Join(cfg.Managed.RuntimeDir, "gateway.pid")
	if b, err := os.ReadFile(pidPath); err == nil {
		var pid int
		if _, err := fmt.Sscanf(string(b), "%d", &pid); err == nil && pid > 0 {
			if p, err := os.FindProcess(pid); err == nil && p.Signal(syscall.Signal(0)) == nil {
				return fmt.Errorf("start: already running (pid %d)", pid)
			}
		}
	}
	if err := WriteUnit(cfg); err != nil {
		return err
	}
	out, err := serviceCommand(cfg, "start")
	if err != nil {
		return fmt.Errorf("start: %v: %s", err, out)
	}
	if err := Smoke(cfg); err != nil {
		_, _ = serviceCommand(cfg, "stop")
		return fmt.Errorf("start: readiness smoke failed: %w", err)
	}
	return os.WriteFile(pidPath, []byte(strconvItoa(os.Getpid())), 0600)
}

// Stop stops the service and removes runtime files.
func Stop(cfg *config.Config) error {
	out, err := serviceCommand(cfg, "stop")
	if err != nil {
		return fmt.Errorf("stop: %v: %s", err, out)
	}
	if cfg != nil {
		for _, name := range []string{"gateway.pid", "health-url", "tunnel-client.pid"} {
			_ = os.Remove(filepath.Join(cfg.Managed.RuntimeDir, name))
		}
	}
	return nil
}

// Restart performs a stop/start gap (no overlapping stdio instances).
func Restart(cfg *config.Config) error {
	if err := Stop(cfg); err != nil {
		return err
	}
	return Start(cfg)
}

// Status aggregates unit state, health observations and identity. Unknown
// values are null, never zero.
func Status(cfg *config.Config) (map[string]interface{}, error) {
	if cfg == nil {
		return nil, fmt.Errorf("status: config unavailable")
	}
	active, err := serviceCommand(cfg, "is-active")
	res := map[string]interface{}{
		"unit":                cfg.Managed.UnitName,
		"mode":                cfg.Mode,
		"identity":            cfg.Identity,
		"unit_active":         nil,
		"tunnel_connected":    nil,
		"mcp_ready":           nil,
		"last_audit_category": nil,
	}
	if err == nil && active != "" {
		res["unit_active"] = active
	}
	if cfg.Tunnel.HealthURLFile != "" {
		if b, err := os.ReadFile(cfg.Tunnel.HealthURLFile); err == nil {
			res["health_url_file"] = strings.TrimSpace(string(b))
			res["tunnel_connected"] = true
		}
	}
	if f, err := os.Open(cfg.Audit.Path); err == nil {
		defer f.Close()
		dec := json.NewDecoder(f)
		var last map[string]interface{}
		for {
			var row map[string]interface{}
			if err := dec.Decode(&row); err == io.EOF {
				break
			} else if err != nil {
				break
			} else {
				last = row
			}
		}
		if last != nil {
			res["last_audit_category"] = last["error"]
		}
	}
	return res, nil
}

var credentialPattern = regexp.MustCompile(`(?i)(sk-[A-Za-z0-9_-]{8,}|CONTROL_PLANE_API_KEY=[^ ]+|OPENAI_TUNNEL_API_KEY=[^ ]+|OPENAI_ADMIN_KEY=[^ ]+)`)

// Logs prints a bounded, sanitised journal tail.
func Logs(cfg *config.Config, limit int, follow bool) error {
	if cfg == nil {
		return fmt.Errorf("logs: config unavailable")
	}
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	args := []string{"--user", "-u", cfg.Managed.UnitName, "-n", fmt.Sprintf("%d", limit), "--no-pager"}
	if follow {
		args = append(args, "-f")
	}
	cmd := exec.Command("journalctl", args...)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("logs: %w", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		fmt.Println(credentialPattern.ReplaceAllString(line, "[REDACTED]"))
	}
	return nil
}

// DigestHex is used by setup checks to record approved binary digests.
func DigestHex(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:]), nil
}

func strconvItoa(i int) string {
	if i == 0 {
		return "0"
	}
	neg := i < 0
	if neg {
		i = -i
	}
	var b [24]byte
	pos := len(b)
	for i > 0 {
		pos--
		b[pos] = byte('0' + i%10)
		i /= 10
	}
	if neg {
		pos--
		b[pos] = '-'
	}
	return string(b[pos:])
}
