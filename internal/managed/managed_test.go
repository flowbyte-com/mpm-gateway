package managed

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
)

func setupOptions(t *testing.T) SetupOptions {
	t.Helper()
	root := t.TempDir()
	return SetupOptions{
		ConfigPath:    filepath.Join(root, "gateway.json"),
		SandboxConfig: filepath.Join(root, "gateway.json"),
		Mode:          config.ModeSyntheticPilot,
		PilotRoot:     root,
		BackendBinary: "/bin/true", BackendSHA256: "abc",
		BackendDBPath:  filepath.Join(root, "src/db/mpm.db"),
		BackendSession: "gw-test",
		ExposeAllTools: true,
		TunnelID:       "tunnel_0123456789abcdef0123456789abcdef",
		TunnelClient:   "/bin/true", TunnelClientSHA: "def",
		CredentialRef: "file:" + filepath.Join(root, "runtime.key"),
		ManifestPath:  filepath.Join(root, "manifest.json"),
		LauncherPath:  filepath.Join(root, "launch-sandbox.py"),
		UnitName:      "mpm-gateway-test.service",
		RuntimeDir:    filepath.Join(root, "run"),
		LogPath:       filepath.Join(root, "gateway.log"),
		AuditPath:     filepath.Join(root, "audit/gateway.log"),
	}
}

func TestSetupWritesSecureConfigWithoutLiteralCredentials(t *testing.T) {
	o := setupOptions(t)
	secret := "sk-supersecret-value"
	if err := os.WriteFile(strings.TrimPrefix(o.CredentialRef, "file:"), []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	st, err := os.Stat(o.ConfigPath)
	if err != nil {
		t.Fatal(err)
	}
	if st.Mode().Perm() != 0600 {
		t.Fatalf("config mode = %o, want 600", st.Mode().Perm())
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	if strings.Contains(string(raw), secret) {
		t.Fatal("literal credential written into config")
	}
	var cfg config.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if cfg.Mode != config.ModeSyntheticPilot || !cfg.Backend.ExposeAllTools {
		t.Fatal("setup did not record mode/tool invariant")
	}
	if len(cfg.Operations) != 18 || !strings.Contains(string(raw), `"mpm_search_memories"`) || strings.Contains(string(raw), "omega_search_memories") {
		t.Fatalf("configured allowlist drifted from the 18-operation policy: %v", cfg.Operations)
	}
}

func TestSetupRefusesLiteralCredential(t *testing.T) {
	o := setupOptions(t)
	o.CredentialRef = "sk-literal-secret"
	if err := Setup(o); err == nil {
		t.Fatal("literal credential reference accepted")
	}
}

func TestViewIsSanitised(t *testing.T) {
	o := setupOptions(t)
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	var cfg config.Config
	_ = json.Unmarshal(raw, &cfg)
	v, _ := json.Marshal(View(&cfg))
	if strings.Contains(string(v), "sk-") {
		t.Fatalf("sanitised view leaked credential: %s", v)
	}
	if !strings.Contains(string(v), "file:") {
		t.Fatalf("sanitised view must show reference shape: %s", v)
	}
}

func TestDoctorChecksInvariants(t *testing.T) {
	o := setupOptions(t)
	if err := os.WriteFile(strings.TrimPrefix(o.CredentialRef, "file:"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	var cfg config.Config
	_ = json.Unmarshal(raw, &cfg)
	checks := Doctor(&cfg)
	byName := map[string]Check{}
	for _, c := range checks {
		byName[c.Name] = c
	}
	if byName["backend.tool_exposure"].Status != "PASS" {
		t.Fatal("tool-exposure invariant not reported")
	}
	if byName["credential_ref"].Status != "PASS" {
		t.Fatal("credential reference check failed")
	}
	cfg.Backend.ExposeAllTools = false
	for _, c := range Doctor(&cfg) {
		if c.Name == "backend.tool_exposure" && c.Status != "FAIL" {
			t.Fatal("missing expose-all-tools must fail doctor")
		}
	}
}

func TestProfileUsesReferenceNotLiteral(t *testing.T) {
	o := setupOptions(t)
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	secret := "sk-supersecret-value"
	if err := os.WriteFile(strings.TrimPrefix(o.CredentialRef, "file:"), []byte(secret), 0600); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	var cfg config.Config
	_ = json.Unmarshal(raw, &cfg)
	cfg.Tunnel.ProfilePath = filepath.Join(o.RuntimeDir, "profile.yaml")
	p, err := WriteProfile(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	prof, _ := os.ReadFile(p)
	if strings.Contains(string(prof), secret) {
		t.Fatal("literal credential written into tunnel profile")
	}
	if !strings.Contains(string(prof), "api_key: env:CONTROL_PLANE_API_KEY") {
		t.Fatal("profile must use official control-plane reference")
	}
	if !strings.Contains(string(prof), "_tunnel-mcp") {
		t.Fatal("profile must launch credential-scrubbing child wrapper")
	}
}

func TestProfileCommandIsYAMLQuotedScalar(t *testing.T) {
	o := setupOptions(t)
	// Space-containing paths force the official client to parse one complete
	// quoted scalar rather than treating trailing tokens as plain YAML.
	o.RuntimeDir = filepath.Join(t.TempDir(), "runtime with spaces")
	o.ConfigPath = filepath.Join(o.RuntimeDir, "gateway config.json")
	o.ManifestPath = filepath.Join(o.RuntimeDir, "launch manifest.json")
	o.LauncherPath = filepath.Join(o.RuntimeDir, "launch sandbox.py")
	if err := os.MkdirAll(o.RuntimeDir, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(strings.TrimPrefix(o.CredentialRef, "file:"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	var cfg config.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	cfg.Tunnel.ProfilePath = filepath.Join(o.RuntimeDir, "profile yaml.yaml")
	p, err := WriteProfile(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	prof, _ := os.ReadFile(p)
	exe, _ := os.Executable()
	wantParts := []string{exe, "_tunnel-mcp", "--config", o.ConfigPath, "--manifest", o.ManifestPath, "--launcher", o.LauncherPath}
	found := false
	for _, line := range strings.Split(string(prof), "\n") {
		if !strings.HasPrefix(strings.TrimSpace(line), "command:") {
			continue
		}
		found = true
		value := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "command:"))
		decoded, err := strconv.Unquote(value)
		if err != nil {
			t.Fatalf("command scalar is not a valid quoted YAML/Go scalar: %q", value)
		}
		for _, part := range wantParts {
			if !strings.Contains(decoded, part) {
				t.Fatalf("decoded command lost %q: %q", part, decoded)
			}
		}
		return
	}
	if !found {
		t.Fatal("profile has no command scalar")
	}
}

func TestTunnelMCPScrubsCredentials(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env.txt")
	launcher := filepath.Join(dir, "fake-launcher.sh")
	script := "import os\nopen(" + strconv.Quote(out) + ", \"w\").write(chr(10).join(k + \"=\" + v for k, v in os.environ.items()))\n"
	if err := os.WriteFile(launcher, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("OPENAI_TUNNEL_API_KEY", "sk-should-not-cross")
	t.Setenv("CONTROL_PLANE_API_KEY", "sk-should-not-cross-either")
	t.Setenv("CLOUDFLARED_TOKEN", "sk-should-not-cross-either")
	t.Setenv("PATH", os.Getenv("PATH"))
	err := TunnelMCP("cfg.json", "manifest.json", launcher)
	if err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	s := string(got)
	if strings.Contains(s, "sk-should-not-cross") {
		t.Fatal("credential crossed into launcher environment")
	}
	if !strings.Contains(s, "PATH=") {
		t.Fatal("safe environment variable was dropped")
	}
	if strings.Contains(s, "CLOUDFLARED_TOKEN") {
		t.Fatal("unrelated environment variable crossed into launcher")
	}
}

func TestSetupRefusesBareLiteralCredentialAndInvalidTunnelID(t *testing.T) {
	o := setupOptions(t)
	o.CredentialRef = "plaintextLiteralNoEquals123"
	if err := Setup(o); err == nil {
		t.Fatal("bare literal credential accepted")
	}
	o = setupOptions(t)
	o.TunnelID = "tunnel-invalid\napi_key: sk-injected"
	if err := Setup(o); err == nil {
		t.Fatal("invalid tunnel id accepted")
	}
}

func TestPreflightRefusesInvalidStartConfigurations(t *testing.T) {
	o := setupOptions(t)
	if err := os.WriteFile(strings.TrimPrefix(o.CredentialRef, "file:"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	var cfg config.Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		t.Fatal(err)
	}
	if err := Preflight(&cfg); err == nil {
		t.Fatal("baseline preflight should fail on deliberately fake digests")
	}
}

func TestCanonicalConfigPathIsUsedByUnitAndProfile(t *testing.T) {
	o := setupOptions(t)
	if err := os.WriteFile(strings.TrimPrefix(o.CredentialRef, "file:"), []byte("key"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := Setup(o); err != nil {
		t.Fatal(err)
	}
	raw, _ := os.ReadFile(o.ConfigPath)
	var cfg config.Config
	_ = json.Unmarshal(raw, &cfg)
	if !strings.Contains(UnitText(&cfg), o.ConfigPath) {
		t.Fatal("unit does not reference the canonical config path")
	}
	p, err := WriteProfile(&cfg)
	if err != nil {
		t.Fatal(err)
	}
	prof, _ := os.ReadFile(p)
	if !strings.Contains(string(prof), o.ConfigPath) {
		t.Fatal("profile does not reference the canonical config path")
	}
	if !strings.Contains(string(prof), "--launcher") {
		t.Fatal("profile omits the approved launcher path")
	}
}

func TestStatusDoesNotExposeHealthURL(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "health-url")
	if err := os.WriteFile(p, []byte("http://127.0.0.1:1/health?token=sk-secretvalue\n"), 0600); err != nil {
		t.Fatal(err)
	}
	cfg := &config.Config{Mode: config.ModeSyntheticPilot, Tunnel: config.Tunnel{HealthURLFile: p},
		Managed: config.Managed{UnitName: "offline.service", RuntimeDir: dir}}
	st, err := Status(cfg)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := json.Marshal(st)
	if strings.Contains(string(b), "sk-secretvalue") || strings.Contains(string(b), "health_url_file") {
		t.Fatalf("status exposed health URL: %s", b)
	}
	if _, ok := st["mcp_ready"]; !ok {
		t.Fatal("readiness state missing")
	}
}

func TestLogsRedactsCredentials(t *testing.T) {
	line := "INFO key=sk-abcdefgh1234 OPENAI_TUNNEL_API_KEY=sk-secret CONTROL_PLANE_API_KEY=sk-other"
	got := credentialPattern.ReplaceAllString(line, "[REDACTED]")
	if strings.Contains(got, "sk-") {
		t.Fatalf("credential not redacted: %s", got)
	}
}
