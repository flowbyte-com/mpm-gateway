package backend

import (
	"context"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/policy"
	"github.com/flowbyte-com/mpm-gateway/internal/sandbox"
	"github.com/flowbyte-com/mpm-gateway/internal/testhelp"
)

func testConfig(t *testing.T) *config.Config {
	t.Helper()
	cfg, err := config.Load(testhelp.PilotConfigPath(t))
	if err != nil {
		t.Fatalf("load pilot config: %v", err)
	}
	return cfg
}

// portableConfig builds a self-contained synthetic config for refusal
// tests. No host-pinned paths are needed: each test reaches the exact
// refusal condition it names (digest, symlink or missing isolator).
func portableConfig(t *testing.T) *config.Config {
	t.Helper()
	root := t.TempDir()
	ws := filepath.Join(root, "pilot")
	if err := os.MkdirAll(filepath.Join(ws, "src", "db"), 0700); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "backend")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\nexit 0\n"), 0755); err != nil {
		t.Fatal(err)
	}
	sum, err := Digest(bin)
	if err != nil {
		t.Fatal(err)
	}
	return &config.Config{
		Mode: config.ModeSyntheticPilot,
		Backend: config.Backend{
			Binary: bin, SHA256: sum, Workspace: ws,
			DBPath: filepath.Join(ws, "src", "db", "mpm.db"), PilotRoot: ws,
			SessionID: "portable-test",
		},
		Transports: config.Transports{Stdio: config.Stdio{Enabled: true}},
		Limits: config.Limits{
			MaxQueryChars: 300, DefaultLimit: 10, MaxLimit: 25,
			MaxRequestBytes: 8192, MaxResponseBytes: 32768,
			BackendTimeoutMs: 30000, MaxConcurrency: 8,
		},
		Audit:     config.Audit{Path: filepath.Join(ws, "audit.log")},
		Isolation: config.Isolation{Backend: "bubblewrap"},
	}
}

// marshalResult renders a backend result to searchable text.
func resultText(t *testing.T, res interface{}) string {
	t.Helper()
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatalf("marshal backend result: %v", err)
	}
	return string(raw)
}

func mustCall(t *testing.T, be *Backend, op string, args map[string]interface{}) string {
	t.Helper()
	cfg := testConfig(t)
	call, err := policy.ValidateAndTranslate(op, args, cfg)
	if err != nil {
		t.Fatalf("policy refused valid %s: %v", op, err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := be.Call(ctx, call)
	if err != nil {
		t.Fatalf("backend call %s failed: %v", op, err)
	}
	return resultText(t, res)
}

func TestBackendRetrievesFixtures(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandboxed backend")
	}
	cfg := testConfig(t)
	fx := testhelp.Fixtures(t)
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	defer be.Close()

	out := mustCall(t, be, "mpm_search_memories", map[string]interface{}{"query": "pilot fixture alpha"})
	if !strings.Contains(out, fx["mem_alpha"]) {
		t.Errorf("search memories alpha: fixture id %s not in result", fx["mem_alpha"])
	}
	out = mustCall(t, be, "mpm_get_memory", map[string]interface{}{"id": fx["mem_bravo"]})
	if !strings.Contains(out, fx["mem_bravo"]) || !strings.Contains(out, "bravo") {
		t.Errorf("get memory bravo: fixture not in result")
	}
	out = mustCall(t, be, "mpm_search_decisions", map[string]interface{}{"query": "bubblewrap"})
	if !strings.Contains(out, fx["dec_isolation"]) {
		t.Errorf("search decisions: fixture id %s not in result", fx["dec_isolation"])
	}
	out = mustCall(t, be, "mpm_get_decision", map[string]interface{}{"id": fx["dec_pinning"]})
	if !strings.Contains(out, fx["dec_pinning"]) {
		t.Errorf("get decision: fixture id %s not in result", fx["dec_pinning"])
	}
	out = mustCall(t, be, "mpm_search_lessons", map[string]interface{}{"query": "audit logs"})
	if !strings.Contains(out, fx["les_audit"]) {
		t.Errorf("search lessons: fixture id %s not in result", fx["les_audit"])
	}
}

func TestBackendExcludesSoftDeleted(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandboxed backend")
	}
	cfg := testConfig(t)
	fx := testhelp.Fixtures(t)
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	defer be.Close()

	out := mustCall(t, be, "mpm_search_memories", map[string]interface{}{"query": "foxtrot retired"})
	if strings.Contains(out, fx["mem_deleted"]) {
		t.Errorf("soft-deleted memory %s must not appear in search", fx["mem_deleted"])
	}
}

func TestBackendDigestMismatchRefused(t *testing.T) {
	cfg := portableConfig(t)
	cfg.Backend.SHA256 = "0000000000000000000000000000000000000000000000000000000000000000"
	if _, err := New(cfg); err == nil {
		t.Error("digest mismatch: expected refusal")
	}
}

func TestSymlinkedWorkspaceRefused(t *testing.T) {
	cfg := portableConfig(t)
	link := filepath.Join(t.TempDir(), "ws-link")
	if err := os.Symlink(cfg.Backend.Workspace, link); err != nil {
		t.Skip("symlinks unsupported here")
	}
	cfg.Backend.Workspace = link
	cfg.Backend.DBPath = filepath.Join(link, "src", "db", "mpm.db")
	if _, err := New(cfg); err == nil {
		t.Error("symlinked workspace: expected refusal")
	}
}

func TestMissingIsolatorFailsClosed(t *testing.T) {
	old := sandbox.Bwrap
	sandbox.Bwrap = "/nonexistent/bwrap-missing"
	defer func() { sandbox.Bwrap = old }()
	cfg := portableConfig(t)
	if _, err := New(cfg); err == nil {
		t.Error("missing bubblewrap: expected fail-closed refusal")
	}
}

// runProbe executes a command under the exact sandbox bind set, replacing
// the backend binary with the given probe binary.
func runProbe(t *testing.T, cfg *config.Config, probe string, args ...string) (string, error) {
	t.Helper()
	env := sandbox.ChildEnv(cfg, "/workspace/home")
	argv, err := sandbox.Argv(cfg, env)
	if err != nil {
		t.Fatalf("sandbox argv: %v", err)
	}
	// Swap the trailing backend invocation for the probe.
	probeArgv := append([]string{}, argv[:len(argv)-1]...)
	probeArgv = append(probeArgv, probe)
	probeArgv = append(probeArgv, args...)
	cmd := exec.Command(probeArgv[0], probeArgv[1:]...)
	out, err := cmd.CombinedOutput()
	return string(out), err
}

func TestSandboxHidesProduction(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	cfg := testConfig(t)
	if out, err := runProbe(t, cfg, "/usr/bin/test", "-e", "/home/v/.mpm"); err == nil {
		t.Errorf("production workspace visible inside sandbox (out=%q)", out)
	}
	if out, err := runProbe(t, cfg, "/usr/bin/test", "-e", "/home/v/.mpm/src/db/mpm.db"); err == nil {
		t.Errorf("production database visible inside sandbox (out=%q)", out)
	}
	if out, err := runProbe(t, cfg, "/usr/bin/test", "-e", "/workspace/src/db/mpm.db"); err != nil {
		t.Errorf("pilot database must be visible inside sandbox: %v %q", err, out)
	}
}

func TestSandboxStripsSecrets(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	t.Setenv("GW_TEST_CANARY", "canary-marker-12345")
	t.Setenv("MINIMAX_API_KEY", "fake-minimax-key")
	t.Setenv("OPENAI_API_KEY", "fake-openai-key")
	cfg := testConfig(t)
	out, err := runProbe(t, cfg, "/usr/bin/env")
	if err != nil {
		t.Fatalf("env probe failed: %v %s", err, out)
	}
	for _, secret := range []string{"canary-marker-12345", "fake-minimax-key", "fake-openai-key"} {
		if strings.Contains(out, secret) {
			t.Errorf("secret leaked into sandbox environment: %q", secret)
		}
	}
	if !strings.Contains(out, "MPM_WORKSPACE=/workspace") {
		t.Error("MPM_WORKSPACE=/workspace missing inside sandbox")
	}
	if !strings.Contains(out, "MPM_REQUIRED_DB_PATH=/workspace/src/db/mpm.db") {
		t.Error("MPM_REQUIRED_DB_PATH missing inside sandbox")
	}
}

func TestBackendFalseBinaryFailsClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	falseBin, _ := filepath.EvalSymlinks("/usr/bin/false")
	sum, err := Digest(falseBin)
	if err != nil {
		t.Skip("no /usr/bin/false here")
	}
	cfg := testConfig(t)
	cfg.Backend.Binary = falseBin
	cfg.Backend.SHA256 = sum
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New with /usr/bin/false: %v", err)
	}
	defer be.Close()
	call, _ := policy.ValidateAndTranslate("mpm_search_memories", map[string]interface{}{"query": "x"}, testConfig(t))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := be.Call(ctx, call); err == nil {
		t.Error("false backend: expected fail-closed error")
	}
}

func TestBackendTimeoutFailsClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	cfg := testConfig(t)
	cfg.Limits.BackendTimeoutMs = 1 // backend boot alone takes ~1s
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	defer be.Close()
	call, _ := policy.ValidateAndTranslate("mpm_search_memories", map[string]interface{}{"query": "x"}, testConfig(t))
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := be.Call(ctx, call); err == nil {
		t.Error("1ms timeout: expected deadline error")
	}
}

func TestBackendCloseThenCallRecovers(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	cfg := testConfig(t)
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	defer be.Close()
	mustCall(t, be, "mpm_search_memories", map[string]interface{}{"query": "alpha"})
	if err := be.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	// A terminated backend must not poison later requests: the next call
	// respawns and succeeds. No automatic retry of the killed call occurs.
	mustCall(t, be, "mpm_search_memories", map[string]interface{}{"query": "bravo"})
}
