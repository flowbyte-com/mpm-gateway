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
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/flowbyte-com/mpm-gateway/internal/backend"
	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/policy"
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

// allowedOperationNames derives the configured allowlist from the single
// authoritative policy table so setup and the gateway cannot drift apart.
func allowedOperationNames() []string {
	names := make([]string, 0, len(policy.Ops))
	for _, op := range policy.Ops {
		names = append(names, op.Name)
	}
	return names
}

// Setup writes a strict 0600 configuration. It never writes credential values.
func Setup(o SetupOptions) error {
	p, err := filepath.Abs(o.ConfigPath)
	if err != nil || o.ConfigPath == "" {
		return fmt.Errorf("setup: absolute --config required")
	}
	if err := config.ValidateCredentialRef(o.CredentialRef); err != nil {
		return fmt.Errorf("setup: %w", err)
	}
	if o.TunnelID != "" {
		if err := config.ValidateTunnelID(o.TunnelID); err != nil {
			return fmt.Errorf("setup: %w", err)
		}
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
			ConfigPath: p, ManifestPath: o.ManifestPath, LauncherPath: o.LauncherPath, ServiceSec: 30,
		},
		Operations: allowedOperationNames(),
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
	if err := os.MkdirAll(filepath.Dir(p), 0700); err != nil {
		return err
	}
	if err := os.WriteFile(p, append(raw, '\n'), 0600); err != nil {
		return err
	}
	return os.Chmod(p, 0600)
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
		"config":     configPathOf(cfg),
	}
}

// Check is one doctor result.
type Check struct {
	Name   string `json:"name"`
	Status string `json:"status"`
	Detail string `json:"detail"`
}

// Doctor is the single authoritative preflight check set. It never prints or
// logs credential values.
func Doctor(cfg *config.Config) []Check {
	out := []Check{}
	add := func(n, s, d string) { out = append(out, Check{n, s, d}) }
	if cfg == nil {
		add("config", "FAIL", "not loaded")
		return out
	}
	add("mode", "PASS", cfg.Mode)
	if cfg.Managed.ConfigPath == "" || !filepath.IsAbs(cfg.Managed.ConfigPath) {
		add("config.canonical_path", "FAIL", "managed.config_path must be absolute")
	} else if _, cerr := config.Load(cfg.Managed.ConfigPath); cerr != nil {
		add("config.canonical_path", "FAIL", fmt.Sprintf("canonical config does not parse: %v", cerr))
	} else {
		add("config.canonical_path", "PASS", cfg.Managed.ConfigPath)
	}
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
	if cfg.Tunnel.ID != "" {
		if err := config.ValidateTunnelID(cfg.Tunnel.ID); err != nil {
			add("tunnel.id", "FAIL", err.Error())
		} else {
			add("tunnel.id", "PASS", "tunnel identifier format valid")
		}
	}
	if err := config.ValidateCredentialRef(cfg.Tunnel.CredentialRef); err != nil {
		add("credential_ref", "FAIL", err.Error())
	} else if strings.HasPrefix(cfg.Tunnel.CredentialRef, "file:") {
		p := strings.TrimPrefix(cfg.Tunnel.CredentialRef, "file:")
		if st, err := os.Stat(p); err != nil {
			add("credential_ref", "FAIL", "file reference missing")
		} else if st.Mode().Perm()&0077 != 0 {
			add("credential_ref", "FAIL", "credential file must be private (0600)")
		} else {
			add("credential_ref", "PASS", "0600 private credential file")
		}
	} else if _, err := credential(cfg); err != nil {
		add("credential_ref", "FAIL", "environment credential reference is not available")
	} else {
		add("credential_ref", "PASS", "environment reference available")
	}
	if cfg.Managed.UnitName == "" {
		add("service.unit", "FAIL", "unit name required")
	} else {
		add("service.unit", "PASS", cfg.Managed.UnitName)
	}
	if cfg.Managed.RuntimeDir == "" || cfg.Managed.LogPath == "" {
		add("service.runtime", "FAIL", "runtime dir and log path required")
	} else {
		add("service.runtime", "PASS", "runtime dir and log path configured")
	}
	if cfg.Managed.ManifestPath == "" {
		add("manifest", "FAIL", "launcher manifest required")
	} else if st, err := os.Stat(cfg.Managed.ManifestPath); err != nil || !st.Mode().IsRegular() {
		add("manifest", "FAIL", "manifest missing or not a regular file")
	} else {
		add("manifest", "PASS", cfg.Managed.ManifestPath)
	}
	launcher := cfg.Managed.LauncherPath
	if launcher == "" {
		exe, _ := os.Executable()
		launcher = filepath.Join(filepath.Dir(exe), "scripts", "launch-sandbox.py")
	}
	if st, err := os.Stat(launcher); err != nil || !st.Mode().IsRegular() {
		add("launcher", "FAIL", "trusted launcher missing or not a regular file")
	} else {
		add("launcher", "PASS", launcher)
	}
	if cfg.Audit.Path == "" {
		add("audit.path", "FAIL", "audit path required")
	} else if dir := filepath.Dir(cfg.Audit.Path); dir != "" {
		if err := os.MkdirAll(dir, 0700); err != nil {
			add("audit.path", "FAIL", err.Error())
		} else {
			add("audit.path", "PASS", "metadata-only audit directory ready")
		}
	}
	return out
}

// Preflight is the single gate used by every service-start verb. It never
// relies on an earlier setup or doctor invocation as continuing authorisation.
func Preflight(cfg *config.Config) error {
	if cfg == nil {
		return fmt.Errorf("preflight: config unavailable")
	}
	if _, err := config.Load(cfg.Managed.ConfigPath); err != nil {
		return fmt.Errorf("preflight: canonical config unreadable: %w", err)
	}
	if configPathOf(cfg) != cfg.Managed.ConfigPath {
		return fmt.Errorf("preflight: unit/profile config path differs from canonical config")
	}
	for _, c := range Doctor(cfg) {
		if c.Status == "FAIL" {
			return fmt.Errorf("preflight: %s: %s", c.Name, c.Detail)
		}
	}
	return nil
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
	if cfg.Managed.ConfigPath != "" {
		return cfg.Managed.ConfigPath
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
		p := strings.TrimPrefix(ref, "file:")
		b, err := os.ReadFile(p)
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
	if err := config.ValidateTunnelID(cfg.Tunnel.ID); err != nil {
		return "", err
	}
	if _, err := credential(cfg); err != nil {
		return "", err
	}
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
	launcher := cfg.Managed.LauncherPath
	mcpCommand := fmt.Sprintf("%s _tunnel-mcp --config %s --manifest %s", shellQuote(exe), shellQuote(configPathOf(cfg)), shellQuote(cfg.Managed.ManifestPath))
	if launcher != "" {
		mcpCommand += " --launcher " + shellQuote(launcher)
	}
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
      command: %q
  stdio_failure_policy: exit
`, cfg.Tunnel.ID, cfg.Tunnel.HealthListen, cfg.Tunnel.HealthURLFile,
		filepath.Join(dir, "tunnel-client.pid"), mcpCommand)
	if err := os.WriteFile(p, []byte(profile), 0600); err != nil {
		return "", err
	}
	return p, nil
}

// safeEnv is the narrow environment passed to the official client, its stdio
// child wrapper and the readiness smoke. Credentials and connectivity-affecting
// operator variables are never inherited.
func safeEnv(extra ...string) []string {
	allow := map[string]bool{"PATH": true, "HOME": true, "TMPDIR": true, "LANG": true, "LC_ALL": true, "TZ": true}
	env := []string{}
	for _, kv := range os.Environ() {
		if allow[strings.SplitN(kv, "=", 2)[0]] {
			env = append(env, kv)
		}
	}
	return append(env, extra...)
}

type redactWriter struct {
	w       io.Writer
	re      *regexp.Regexp
	secrets []string
}

func (r *redactWriter) Write(p []byte) (int, error) {
	s := string(p)
	for _, secret := range r.secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	s = bearerPattern.ReplaceAllString(s, "[REDACTED]")
	s = r.re.ReplaceAllString(s, "[REDACTED]")
	if _, err := io.WriteString(r.w, s); err != nil {
		return 0, err
	}
	return len(p), nil
}

func outputFilter(cfg *config.Config) *redactWriter {
	secrets := []string{}
	if cfg != nil {
		if v, err := credential(cfg); err == nil {
			secrets = append(secrets, v)
		}
	}
	return &redactWriter{
		w:       os.Stderr,
		re:      credentialPattern,
		secrets: secrets,
	}
}

// RunTunnel is the foreground service body. The official client is intended
// to remain running until explicitly stopped, cancelled or terminated by its
// service lifecycle; startup readiness is bounded elsewhere, not here.
func RunTunnel(cfg *config.Config) error {
	p, err := WriteProfile(cfg)
	if err != nil {
		return err
	}
	v, err := credential(cfg)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	cmd := exec.Command(cfg.Tunnel.ClientExecutable, "run", "--profile-file", p)
	cmd.Env = safeEnv("CONTROL_PLANE_API_KEY="+v, "OPENAI_TUNNEL_API_KEY=")
	// A dedicated process group lets shutdown terminate descendants that
	// inherited stdio; WaitDelay bounds a stalled io copy if one survives.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.WaitDelay = 5 * time.Second
	cmd.Stdin = os.Stdin
	filter := outputFilter(cfg)
	cmd.Stdout = filter
	cmd.Stderr = filter
	if err := cmd.Start(); err != nil {
		return err
	}
	pgid := -cmd.Process.Pid
	defer func() { _ = syscall.Kill(pgid, syscall.SIGKILL) }()
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		_ = syscall.Kill(pgid, syscall.SIGTERM)
		select {
		case err := <-done:
			return err
		case <-time.After(5 * time.Second):
			_ = syscall.Kill(pgid, syscall.SIGKILL)
			return fmt.Errorf("tunnel: shutdown timed out")
		}
	}
}

// TunnelMCP is the child command given to tunnel-client. It uses a narrow
// environment allowlist before invoking the trusted launcher.
func TunnelMCP(sandboxCfg, manifest, launcher string) error {
	if launcher == "" {
		exe, err := os.Executable()
		if err != nil {
			return err
		}
		launcher = filepath.Join(filepath.Dir(exe), "scripts", "launch-sandbox.py")
	}
	cmd := exec.Command("python3", launcher, "--manifest", manifest, "--config", sandboxCfg)
	cmd.Env = safeEnv()
	cmd.Stdin, cmd.Stdout, cmd.Stderr = os.Stdin, os.Stdout, os.Stderr
	return cmd.Run()
}

// ReadinessRecord binds a successful retrieval smoke to the exact config and
// service state that produced it.
type ReadinessRecord struct {
	ConfigPath string `json:"config_path"`
	ConfigHash string `json:"config_sha256"`
	Unit       string `json:"unit"`
	Mode       string `json:"mode"`
	Tools      int    `json:"tools"`
	At         string `json:"at"`
}

func readinessPath(cfg *config.Config) string {
	return filepath.Join(cfg.Managed.RuntimeDir, "readiness.json")
}

func configDigest(cfg *config.Config) string {
	b, err := os.ReadFile(configPathOf(cfg))
	if err != nil {
		return ""
	}
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Smoke performs one bounded end-to-end MCP retrieval through the launcher
// with a scrubbed environment, before readiness is declared.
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
	// env -i discards the mcp-go client's inherited environment before the
	// trusted launcher is spawned.
	argv := []string{"env", "-i", "PATH=" + os.Getenv("PATH"), "HOME=" + os.Getenv("HOME"),
		"TMPDIR=" + os.Getenv("TMPDIR"), "python3", launcher,
		"--manifest", manifest, "--config", configPathOf(cfg)}
	c, err := client.NewStdioMCPClient(argv[0], nil, argv[1:]...)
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
	if err != nil {
		return fmt.Errorf("smoke: tools/list: %w", err)
	}
	if len(tools.Tools) == 0 {
		return fmt.Errorf("smoke: tools/list returned no operations")
	}
	res, err := c.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: "mpm_search_memories", Arguments: map[string]interface{}{"query": "smoke"},
	}})
	if err != nil {
		return fmt.Errorf("smoke: call: %w", err)
	}
	if res == nil || res.IsError {
		return fmt.Errorf("smoke: retrieval did not succeed")
	}
	rec := ReadinessRecord{ConfigPath: configPathOf(cfg), ConfigHash: configDigest(cfg),
		Unit: cfg.Managed.UnitName, Mode: cfg.Mode, Tools: len(tools.Tools), At: time.Now().UTC().Format(time.RFC3339)}
	raw, _ := json.MarshalIndent(rec, "", "  ")
	if err := os.WriteFile(readinessPath(cfg), append(raw, '\n'), 0600); err != nil {
		return fmt.Errorf("smoke: readiness record: %w", err)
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

func serviceMainPID(cfg *config.Config) int {
	out, err := serviceCommand(cfg, "show", "-p", "MainPID", "--value")
	if err != nil {
		return 0
	}
	pid, err := strconv.Atoi(strings.TrimSpace(out))
	if err != nil || pid <= 0 {
		return 0
	}
	return pid
}

func withInstanceLock(cfg *config.Config, wait time.Duration, fn func() error) error {
	if cfg == nil || cfg.Managed.RuntimeDir == "" {
		return fmt.Errorf("service: runtime dir required")
	}
	if err := os.MkdirAll(cfg.Managed.RuntimeDir, 0700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(cfg.Managed.RuntimeDir, "gateway.lock"), os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return err
	}
	defer f.Close()
	deadline := time.Now().Add(wait)
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			break
		}
		if wait <= 0 || time.Now().After(deadline) {
			return fmt.Errorf("service: another gateway management operation is in progress")
		}
		time.Sleep(50 * time.Millisecond)
	}
	defer func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }()
	return fn()
}

func serviceWait(cfg *config.Config) time.Duration {
	if cfg != nil && cfg.Managed.ServiceSec > 0 {
		return time.Duration(cfg.Managed.ServiceSec) * time.Second
	}
	return 30 * time.Second
}

func killDescendants(pid int) {
	if pid <= 0 {
		return
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return
	}
	children := []int{}
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		n, err := strconv.Atoi(e.Name())
		if err != nil || n == pid {
			continue
		}
		b, err := os.ReadFile(fmt.Sprintf("/proc/%d/stat", n))
		if err != nil {
			continue
		}
		s := string(b)
		i := strings.LastIndex(s, ")")
		if i < 0 || i+2 >= len(s) {
			continue
		}
		f := strings.Fields(s[i+2:])
		if len(f) >= 2 && f[1] == strconv.Itoa(pid) {
			children = append(children, n)
		}
	}
	for _, child := range children {
		killDescendants(child)
		if p, err := os.FindProcess(child); err == nil {
			_ = p.Signal(syscall.SIGTERM)
		}
	}
}

func startLocked(cfg *config.Config, announce bool) error {
	if err := Preflight(cfg); err != nil {
		return err
	}
	active, err := serviceCommand(cfg, "is-active")
	if err == nil && strings.TrimSpace(active) == "active" {
		return fmt.Errorf("start: service already active")
	}
	if _, err := WriteProfile(cfg); err != nil {
		return err
	}
	if err := WriteUnit(cfg); err != nil {
		return err
	}
	if out, err := serviceCommand(cfg, "start"); err != nil {
		return fmt.Errorf("start: %v: %s", err, out)
	}
	if err := Smoke(cfg); err != nil {
		_, _ = serviceCommand(cfg, "stop")
		_ = os.Remove(readinessPath(cfg))
		return fmt.Errorf("start: readiness smoke failed: %w", err)
	}
	if pid := serviceMainPID(cfg); pid > 0 {
		if err := os.WriteFile(filepath.Join(cfg.Managed.RuntimeDir, "gateway.pid"), []byte(strconv.Itoa(pid)), 0600); err != nil {
			return fmt.Errorf("start: service pid: %w", err)
		}
	}
	if announce {
		return nil
	}
	return nil
}

// Start enforces a single instance and validates every requirement before any
// service side effect.
func Start(cfg *config.Config) error {
	return withInstanceLock(cfg, 0, func() error { return startLocked(cfg, false) })
}

func stopLocked(cfg *config.Config) error {
	pid := serviceMainPID(cfg)
	if pid <= 0 {
		if b, err := os.ReadFile(filepath.Join(cfg.Managed.RuntimeDir, "gateway.pid")); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(b)))
		}
	}
	if out, err := serviceCommand(cfg, "stop"); err != nil {
		return fmt.Errorf("stop: %v: %s", err, out)
	}
	killDescendants(pid)
	for _, name := range []string{"gateway.pid", "health-url", "tunnel-client.pid", "tunnel-profile.yaml", "readiness.json"} {
		_ = os.Remove(filepath.Join(cfg.Managed.RuntimeDir, name))
	}
	return nil
}

// Stop stops the service, terminates descendants and removes runtime files.
func Stop(cfg *config.Config) error {
	return withInstanceLock(cfg, serviceWait(cfg), func() error { return stopLocked(cfg) })
}

// Restart performs a stop/start gap under one instance lock.
func Restart(cfg *config.Config) error {
	return withInstanceLock(cfg, serviceWait(cfg), func() error {
		if err := stopLocked(cfg); err != nil {
			return err
		}
		return startLocked(cfg, false)
	})
}

func readinessValid(cfg *config.Config) bool {
	b, err := os.ReadFile(readinessPath(cfg))
	if err != nil {
		return false
	}
	var rec ReadinessRecord
	if json.Unmarshal(b, &rec) != nil {
		return false
	}
	if rec.ConfigPath != configPathOf(cfg) || rec.ConfigHash != configDigest(cfg) ||
		rec.Unit != cfg.Managed.UnitName || rec.Mode != cfg.Mode || rec.Tools == 0 {
		return false
	}
	t, err := time.Parse(time.RFC3339, rec.At)
	return err == nil && time.Since(t) < 24*time.Hour
}

func tunnelObserved(cfg *config.Config) (bool, string) {
	raw, err := os.ReadFile(cfg.Tunnel.HealthURLFile)
	if err != nil {
		return false, "no health observation"
	}
	st, err := os.Stat(cfg.Tunnel.HealthURLFile)
	if err != nil || time.Since(st.ModTime()) > 60*time.Second {
		return false, "stale health observation"
	}
	u, err := url.Parse(strings.TrimSpace(string(raw)))
	if err != nil || u.Scheme != "http" || !isLoopback(u.Hostname()) {
		return false, "invalid health endpoint"
	}
	u.RawQuery = ""
	u.Path = "/health"
	client := &http.Client{Timeout: 3 * time.Second}
	resp, err := client.Get(u.String())
	if err != nil {
		return false, "health endpoint unreachable"
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, "health endpoint refused"
	}
	var body map[string]interface{}
	if json.NewDecoder(resp.Body).Decode(&body) != nil {
		return false, "health response unreadable"
	}
	if ready, ok := body["ready"].(bool); ok && !ready {
		return false, "health reports not ready"
	}
	return true, "observed"
}

func isLoopback(host string) bool {
	return host == "localhost" || host == "127.0.0.1" || host == "::1"
}

// Status aggregates three distinct states: process running, MCP retrieval
// readiness and observed remote tunnel connectivity. Unknown values are null.
func Status(cfg *config.Config) (map[string]interface{}, error) {
	if cfg == nil {
		return nil, fmt.Errorf("status: config unavailable")
	}
	active, err := serviceCommand(cfg, "is-active")
	res := map[string]interface{}{
		"unit": cfg.Managed.UnitName, "mode": cfg.Mode, "identity": cfg.Identity,
		"unit_active": nil, "process_pid": nil, "mcp_ready": nil,
		"tunnel_connected": nil, "health_observation": "unverified",
		"last_audit_category": nil,
	}
	if strings.TrimSpace(active) != "" {
		// systemctl is-active exits 3 for "inactive" and 4 for "unknown";
		// the printed state is authoritative even with a nonzero status.
		res["unit_active"] = strings.TrimSpace(active)
	} else {
		res["health_observation"] = "service state unavailable"
	}
	if pid := serviceMainPID(cfg); pid > 0 {
		res["process_pid"] = pid
	}
	if err == nil && strings.TrimSpace(active) == "active" {
		res["mcp_ready"] = readinessValid(cfg)
		connected, observation := tunnelObserved(cfg)
		res["tunnel_connected"] = connected
		res["health_observation"] = observation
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

var (
	credentialPattern = regexp.MustCompile(`(?i)(sk-[A-Za-z0-9_-]{8,}|[A-Za-z_][A-Za-z0-9_]*[=:][ \t]*[^\s]+)`)
	bearerPattern     = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._-]{6,}`)
)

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
	cmd.Stderr = outputFilter(cfg)
	out, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("logs: %w", err)
	}
	filter := outputFilter(cfg)
	for _, line := range strings.Split(string(out), "\n") {
		if line == "" {
			continue
		}
		fmt.Println(filter.redact(line))
	}
	return nil
}

func (r *redactWriter) redact(s string) string {
	for _, secret := range r.secrets {
		if secret != "" {
			s = strings.ReplaceAll(s, secret, "[REDACTED]")
		}
	}
	s = bearerPattern.ReplaceAllString(s, "[REDACTED]")
	return r.re.ReplaceAllString(s, "[REDACTED]")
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
