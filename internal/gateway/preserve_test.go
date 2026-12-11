package gateway

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"os/exec"
	"sort"
	"strings"
	"testing"
)

// Preservation gate: synthetic knowledge values must be unchanged by the
// retrieval suite. Runs around every test in this package via TestMain.
// Incidental telemetry (tool_invocations, retrieval_metadata) is expected to
// grow on reads: it is reported as a permitted delta, never asserted away.
//
// Prerequisites are fail-closed. A missing pilot DB or sqlite3 CLI must never
// look like a passing full suite: the gate exits non-zero before m.Run().
var preserveDB string

// ownedTable names a table in the pilot knowledge base whose ordered content
// is protected. Required tables must exist; optional tables are hashed when
// present. Telemetry tables are deliberately absent: they are reported via
// telemetryCounts instead.
type ownedTable struct {
	name     string
	required bool
}

// ownedTables covers every knowledge-bearing table the seed creates or the
// pinned backend may own. 'decisions' are rows of memories with
// collection='decisions', so hashing all of memories covers them.
var ownedTables = []ownedTable{
	{"memories", true}, // all collections, including 'decisions'
	{"lessons_base", true},
	{"lesson_proposals", true},
	{"evidence", true},
	{"artifact_provenance", true},
	{"epistemic_provenance", false},
	{"confidence_history", false},
	{"memory_revisions", false},
	{"sessions", false},
	{"topics", false},
	{"topic_memberships", false},
	{"raw_memories", false},
	{"reference_docs", false},
	{"reference_chunks", false},
}

// telemetryTables are permitted to change during a read-only suite. They are
// reported separately and never folded into the knowledge digest.
var telemetryTables = []string{"tool_invocations", "retrieval_metadata"}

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

	// Resolve the pilot DB without the testing.T helper.
	db := ""
	if r, err := testhelpRoot(); err == nil {
		db = r + "/pilot-workspace/src/db/mpm.db"
	}
	if db == "" {
		fmt.Fprintln(os.Stderr, "preservation: cannot resolve project root; pilot db path unknown — failing closed")
		os.Exit(1)
	}
	if _, err := os.Stat(db); err != nil {
		fmt.Fprintf(os.Stderr, "preservation: pilot db not found at %s — run scripts/seed-pilot.sh (failing closed)\n", db)
		os.Exit(1)
	}
	if _, err := exec.LookPath("sqlite3"); err != nil {
		fmt.Fprintln(os.Stderr, "preservation: sqlite3 CLI missing — content snapshot unavailable; failing closed (no full-suite pass)")
		os.Exit(1)
	}
	preserveDB = db

	before, err := snapshot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "preservation: initial snapshot failed: %v — failing closed\n", err)
		os.Exit(1)
	}
	teleBefore := telemetryCounts()

	code := m.Run()

	after, err := snapshot()
	if err != nil {
		fmt.Fprintf(os.Stderr, "preservation: final snapshot failed: %v — failing closed\n", err)
		os.Exit(1)
	}
	teleAfter := telemetryCounts()

	failed := code
	if !snapshotsEqual(before, after) {
		fmt.Fprintln(os.Stderr, "preservation: KNOWLEDGE CONTENT CHANGED")
		for _, name := range tableNames(before, after) {
			if before[name] != after[name] {
				fmt.Fprintf(os.Stderr, "  %s: %s -> %s\n", name, hashLabel(before, name), hashLabel(after, name))
			}
		}
		failed = 1
	} else {
		fmt.Fprintf(os.Stderr, "preservation: knowledge content unchanged across %d owned tables (%s)\n", len(before), combinedDigest(before))
	}
	reportTelemetry(teleBefore, teleAfter)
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

// sqlite3 runs a read-only query against the pilot DB and returns its raw
// list-mode output. Every snapshot query fails loudly: no silent fallback.
func sqlite3Query(args ...string) (string, error) {
	cmd := append([]string{"-batch", preserveDB}, args...)
	out, err := exec.Command("sqlite3", cmd...).CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("sqlite3 %q: %v: %s", strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return string(out), nil
}

func quoteIdent(s string) string {
	return `"` + strings.ReplaceAll(s, `"`, `""`) + `"`
}

func sqlString(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "''") + "'"
}

func tableExists(name string) (bool, error) {
	q := fmt.Sprintf("SELECT count(*) FROM sqlite_master WHERE type='table' AND name=%s;", sqlString(name))
	out, err := sqlite3Query(q)
	if err != nil {
		return false, err
	}
	return strings.TrimSpace(out) != "0", nil
}

// tableColumns returns the ordered column names and the primary-key columns
// (in declared PK order) of a table. When there is no PK, all columns are
// used for ORDER BY so the row order is still deterministic.
func tableColumns(table string) (cols, pk []string, err error) {
	q := fmt.Sprintf("PRAGMA table_info(%s);", quoteIdent(table))
	out, err := sqlite3Query("-separator", "\x1f", q)
	if err != nil {
		return nil, nil, err
	}
	type pkCol struct {
		ordinal int
		name    string
	}
	var pks []pkCol
	for _, line := range strings.Split(strings.TrimRight(out, "\n"), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		f := strings.Split(line, "\x1f")
		if len(f) < 6 {
			return nil, nil, fmt.Errorf("unexpected PRAGMA table_info row for %s: %q", table, line)
		}
		name := strings.TrimSpace(f[1])
		cols = append(cols, name)
		if n := strings.TrimSpace(f[5]); n != "0" {
			var ord int
			if _, e := fmt.Sscanf(n, "%d", &ord); e == nil {
				pks = append(pks, pkCol{ordinal: ord, name: name})
			}
		}
	}
	if len(cols) == 0 {
		return nil, nil, fmt.Errorf("table %s has no columns", table)
	}
	sort.SliceStable(pks, func(i, j int) bool { return pks[i].ordinal < pks[j].ordinal })
	for _, p := range pks {
		pk = append(pk, p.name)
	}
	if len(pk) == 0 {
		pk = append(pk, cols...)
	}
	return cols, pk, nil
}

// hashTable hashes one table's entire ordered content. Every value is encoded
// unambiguously ("N" for NULL, "V"+hex(bytes) otherwise) so delimiter text in
// a memory can never alias another row. The column list is part of the digest
// so schema drift is detected too.
func hashTable(table string) (string, error) {
	cols, pk, err := tableColumns(table)
	if err != nil {
		return "", err
	}
	parts := make([]string, 0, len(cols))
	for _, c := range cols {
		q := quoteIdent(c)
		parts = append(parts, fmt.Sprintf("CASE WHEN %s IS NULL THEN 'N' ELSE 'V'||hex(%s) END", q, q))
	}
	order := make([]string, 0, len(pk))
	for _, c := range pk {
		order = append(order, quoteIdent(c))
	}
	query := fmt.Sprintf("SELECT %s FROM %s ORDER BY %s;", strings.Join(parts, "||'|'||"), quoteIdent(table), strings.Join(order, ", "))
	rows, err := sqlite3Query(query)
	if err != nil {
		return "", err
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s|%s\n", table, strings.Join(cols, "\x1f"))
	_, _ = h.Write([]byte(rows))
	return hex.EncodeToString(h.Sum(nil)), nil
}

// snapshot returns one ordered content hash per present owned table. A missing
// required table or any query error is fatal to the caller (fail closed).
func snapshot() (map[string]string, error) {
	out := map[string]string{}
	for _, t := range ownedTables {
		exists, err := tableExists(t.name)
		if err != nil {
			return nil, err
		}
		if !exists {
			if t.required {
				return nil, fmt.Errorf("required owned table %q missing", t.name)
			}
			continue
		}
		sum, err := hashTable(t.name)
		if err != nil {
			return nil, fmt.Errorf("hash %s: %w", t.name, err)
		}
		out[t.name] = sum
	}
	return out, nil
}

func snapshotsEqual(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if b[k] != v {
			return false
		}
	}
	return true
}

func tableNames(maps ...map[string]string) []string {
	seen := map[string]bool{}
	for _, m := range maps {
		for k := range m {
			seen[k] = true
		}
	}
	names := make([]string, 0, len(seen))
	for k := range seen {
		names = append(names, k)
	}
	sort.Strings(names)
	return names
}

func hashLabel(m map[string]string, table string) string {
	if v, ok := m[table]; ok {
		return v
	}
	return "<absent>"
}

func combinedDigest(m map[string]string) string {
	h := sha256.New()
	for _, name := range tableNames(m) {
		fmt.Fprintf(h, "%s=%s\n", name, m[name])
	}
	return "digest=" + hex.EncodeToString(h.Sum(nil))
}

func telemetryCounts() map[string]string {
	out := map[string]string{}
	for _, t := range telemetryTables {
		raw, err := sqlite3Query(fmt.Sprintf("SELECT COUNT(*) FROM %s;", quoteIdent(t)))
		if err != nil {
			out[t] = "n/a"
			continue
		}
		out[t] = strings.TrimSpace(raw)
	}
	return out
}

func reportTelemetry(before, after map[string]string) {
	for _, t := range telemetryTables {
		fmt.Fprintf(os.Stderr, "preservation: permitted incidental delta %s before=%s after=%s\n", t, before[t], after[t])
	}
}
