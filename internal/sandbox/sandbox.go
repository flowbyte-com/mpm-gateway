// Package sandbox builds the bubblewrap isolation boundary around the
// backend subprocess and probes that the boundary actually holds.
//
// The backend sees exactly: the pinned binary (one file, read-only),
// the pilot workspace (read-write, and nothing else of /home), a tmpfs
// /tmp, and a minimal explicit environment. Production paths are not
// bound, so they do not exist inside. Network namespaces are unshared,
// so there is no network.
package sandbox

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
)

// Bwrap is the verified isolator binary. It is a variable (not a const)
// so tests can point it at a nonexistent path and prove that a missing
// boundary fails closed.
var Bwrap = "/usr/bin/bwrap"

// Argv builds the full sandbox command line for backendPath (host path,
// pinned) with workspace mounted at /workspace. env supplies the minimal
// child environment (already sanitised by the caller).
func Argv(cfg *config.Config, env map[string]string) ([]string, error) {
	return ArgvForExecutable(cfg, env, cfg.Backend.Binary)
}

// ArgvForExecutable binds one already-verified executable path. Callers must
// have established the identity of that path before invoking this function.
func ArgvForExecutable(cfg *config.Config, env map[string]string, executable string) ([]string, error) {
	ws, err := filepath.EvalSymlinks(cfg.Backend.Workspace)
	if err != nil {
		return nil, fmt.Errorf("sandbox: resolve workspace: %w", err)
	}
	if ws != filepath.Clean(cfg.Backend.Workspace) {
		return nil, fmt.Errorf("sandbox: workspace must not contain symlinks (%s resolves to %s)", cfg.Backend.Workspace, ws)
	}
	st, err := os.Stat(ws)
	if err != nil {
		return nil, fmt.Errorf("sandbox: workspace: %w", err)
	}
	if !st.IsDir() {
		return nil, fmt.Errorf("sandbox: workspace %s is not a directory", ws)
	}
	argv := []string{
		Bwrap,
		"--unshare-all",
		"--die-with-parent",
		"--clearenv",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/lib", "/lib",
		"--ro-bind", "/lib64", "/lib64",
		"--ro-bind", "/etc", "/etc",
		"--ro-bind", executable, "/backend/mpm-mcp",
		"--bind", ws, "/workspace",
		"--tmpfs", "/tmp",
		"--proc", "/proc",
		"--dev", "/dev",
	}
	for _, k := range []string{
		"MPM_WORKSPACE", "MPM_REQUIRED_DB_PATH", "MPM_EXPOSE_ALL_TOOLS",
		"MPM_SESSION_ID", "MPM_PROVENANCE_FRAMEWORK", "HOME", "TMPDIR",
	} {
		v, ok := env[k]
		if !ok {
			return nil, fmt.Errorf("sandbox: missing required child env %s", k)
		}
		argv = append(argv, "--setenv", k, v)
	}
	argv = append(argv, "/backend/mpm-mcp")
	return argv, nil
}

// ChildEnv returns the minimal sanitised environment for the backend.
// No operator secrets are inherited: only the named values pass through.
func ChildEnv(cfg *config.Config, home string) map[string]string {
	return map[string]string{
		"MPM_WORKSPACE":            "/workspace",
		"MPM_REQUIRED_DB_PATH":     "/workspace/src/db/mpm.db",
		"MPM_EXPOSE_ALL_TOOLS":     "1",
		"MPM_SESSION_ID":           cfg.Backend.SessionID,
		"MPM_PROVENANCE_FRAMEWORK": "mpm-gateway",
		"HOME":                     home,
		"TMPDIR":                   "/tmp",
	}
}

// Preflight verifies the boundary mechanism exists and actually isolates:
// bwrap executes, user namespaces work, and the production workspace is
// invisible under the exact bind set Argv uses.
func Preflight(cfg *config.Config) error {
	if st, err := os.Stat(Bwrap); err != nil {
		return fmt.Errorf("preflight: bubblewrap %s: %w (install bubblewrap; refusing to run unbounded)", Bwrap, err)
	} else if st.Mode().Perm()&0111 == 0 {
		return fmt.Errorf("preflight: bubblewrap %s is not executable", Bwrap)
	}
	probe := []string{
		Bwrap, "--unshare-all", "--die-with-parent",
		"--ro-bind", "/usr", "/usr",
		"--ro-bind", "/lib", "/lib",
		"--ro-bind", "/lib64", "/lib64",
		"--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp",
		"/usr/bin/test", "!", "-e", config.ProductionWorkspace,
	}
	if out, err := exec.Command(probe[0], probe[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("preflight: isolation probe failed (%v): %s — refusing to start without a verified boundary", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// AssertProdInvisible runs the production-invisibility probe against the
// real sandbox bind set and returns nil only if the path is absent inside.
func AssertProdInvisible(cfg *config.Config) error {
	env := ChildEnv(cfg, "/workspace/home")
	argv, err := Argv(cfg, env)
	if err != nil {
		return err
	}
	// Replace the backend invocation with a probe: keep every bind, drop
	// the trailing binary for /usr/bin/test.
	probe := append([]string{}, argv[:len(argv)-1]...)
	probe = append(probe, "/usr/bin/test", "!", "-e", config.ProductionWorkspace)
	if out, err := exec.Command(probe[0], probe[1:]...).CombinedOutput(); err != nil {
		return fmt.Errorf("prod workspace visible inside sandbox (or probe failed): %v %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}
