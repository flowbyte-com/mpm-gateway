// Package testhelp shared by integration tests: project-root-relative
// pilot config and fixture IDs. Tests fail with a remediation message if
// the pilot has not been seeded (scripts/seed-pilot.sh).
package testhelp

import (
	"bufio"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// ProjectRoot resolves ~/projects/mpm-gateway regardless of the calling
// package's depth.
func ProjectRoot(t *testing.T) string {
	t.Helper()
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("runtime.Caller failed")
	}
	dir := filepath.Dir(file) // .../internal/testhelp
	root := filepath.Dir(filepath.Dir(dir))
	if _, err := os.Stat(filepath.Join(root, "go.mod")); err != nil {
		t.Fatalf("project root not found above %s", dir)
	}
	return root
}

// PilotConfigPath returns the checked-in pilot gateway config.
func PilotConfigPath(t *testing.T) string {
	t.Helper()
	p := filepath.Join(ProjectRoot(t), "mpm-gateway.json")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("missing %s", p)
	}
	return p
}

// Fixtures loads pilot-workspace/.fixtures.env (key=value ids).
func Fixtures(t *testing.T) map[string]string {
	t.Helper()
	p := filepath.Join(ProjectRoot(t), "pilot-workspace", ".fixtures.env")
	f, err := os.Open(p)
	if err != nil {
		t.Fatalf("pilot fixtures not found at %s — run scripts/seed-pilot.sh first", p)
	}
	defer f.Close()
	out := map[string]string{}
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		k, v, ok := strings.Cut(line, "=")
		if ok {
			out[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	if len(out) == 0 {
		t.Fatalf("no fixtures in %s — run scripts/seed-pilot.sh first", p)
	}
	return out
}
