package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Preservation gate: synthetic knowledge values must be unchanged by the
// retrieval suite. Runs around every test in this package via TestMain.
// Incidental telemetry (audit rows, retrieval counters, access timestamps)
// is expected and reported, not asserted away.
var preserveDB string

func TestMain(m *testing.M) {
	// -short = portable subset: no local pinned backend or seeded workspace
	// on generic runners. Full suite stays host-dependent by design.
	// testing.Short() is unavailable before flag.Parse in TestMain; inspect
	// the process arguments directly for the portable subset.
	shortMode := false
	for _, arg := range os.Args[1:] {
		if arg == "-test.short=true" || arg == "-test.short" {
			shortMode = true
		}
	}
	if shortMode {
		os.Exit(m.Run())
	}
	// Resolve the pilot DB without thetesting.T helper.
	db := ""
	if r, err := testhelpRoot(); err == nil {
		db = r + "/pilot-workspace/src/db/mpm.db"
	}
	if _, err := os.Stat(db); err != nil {
		fmt.Fprintf(os.Stderr, "preservation: pilot db not found at %s — run scripts/seed-pilot.sh\n", db)
		os.Exit(1)
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		fmt.Fprintln(os.Stderr, "preservation: sqlite3 CLI missing — content snapshot unavailable (skipped, recorded)")
		os.Exit(m.Run())
	}
	preserveDB = db
	before := snapshot()
	teleBefore := telemetryCounts()
	code := m.Run()
	after := snapshot()
	teleAfter := telemetryCounts()
	failed := code
	if before != after {
		fmt.Fprintf(os.Stderr, "preservation: KNOWLEDGE CONTENT CHANGED\nbefore=%s\nafter =%s\n", before, after)
		failed = 1
	} else {
		fmt.Fprintf(os.Stderr, "preservation: knowledge content unchanged (%s)\n", before)
	}
	fmt.Fprintf(os.Stderr, "preservation: telemetry before=%v after=%v (incidental, expected)\n", teleBefore, teleAfter)
	os.Exit(failed)
}

func testhelpRoot() (string, error) {
	// Internal helper: project root = two levels above internal/testhelp.
	// Reimplemented here to avoid needing *testing.T before TestMain runs.
	wd, err := os.Getwd()
	if err != nil {
		return "", err
	}
	// Tests run with cwd = the package dir: <root>/internal/gateway.
	root := wd
	if strings.HasSuffix(root, "internal/gateway") {
		return strings.TrimSuffix(root, "internal/gateway"), nil
	}
	return "", fmt.Errorf("unexpected cwd %s", wd)
}

func snapshot() string {
	queries := []string{
		"SELECT id || '|' || COALESCE(collection,'') || '|' || content FROM memories ORDER BY id;",
		"SELECT id || '|' || content FROM lessons_base ORDER BY id;",
	}
	h := sha256.New()
	for _, q := range queries {
		out, err := exec.Command("sqlite3", preserveDB, q).CombinedOutput()
		if err != nil {
			fmt.Fprintf(os.Stderr, "preservation: snapshot query failed: %v %s\n", err, out)
			return "SNAPSHOT-FAILED"
		}
		h.Write(out)
	}
	return hex.EncodeToString(h.Sum(nil))
}

func telemetryCounts() map[string]string {
	out := map[string]string{}
	for _, q := range []string{
		"SELECT COUNT(*) FROM tool_invocations;",
		"SELECT COUNT(*) FROM retrieval_metadata;",
	} {
		raw, err := exec.Command("sqlite3", preserveDB, q).CombinedOutput()
		if err != nil {
			out[q] = "n/a"
			continue
		}
		out[q] = strings.TrimSpace(string(raw))
	}
	return out
}
