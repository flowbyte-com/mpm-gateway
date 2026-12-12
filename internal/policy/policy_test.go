package policy

import (
	"strings"
	"testing"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
)

func testConfig() *config.Config {
	return &config.Config{Limits: config.Limits{
		MaxQueryChars: 300, DefaultLimit: 10, MaxLimit: 25,
		MaxRequestBytes: 8192, MaxResponseBytes: 32768,
		BackendTimeoutMs: 30000, MaxConcurrency: 8,
	}}
}

func TestOpsExactlyApprovedReadSurface(t *testing.T) {
	want := []string{
		"mpm_search_memories", "mpm_get_memory", "mpm_search_decisions",
		"mpm_get_decision", "mpm_search_lessons", "omega_get_context",
		"omega_list_theories", "omega_get_theory", "omega_list_evidence",
		"omega_search_references", "omega_get_reference", "omega_list_work",
		"omega_get_work", "omega_assignment_inbox", "omega_assignment_show",
		"omega_handoff_list", "omega_handoff_read", "omega_resolve_pointer",
	}
	if len(Ops) != len(want) {
		t.Fatalf("public surface must be exactly %d ops, got %d", len(want), len(Ops))
	}
	for i, o := range Ops {
		if o.Name != want[i] {
			t.Errorf("op %d: got %q, want %q", i, o.Name, want[i])
		}
	}
}

func TestValidMappings(t *testing.T) {
	cfg := testConfig()
	cases := []struct {
		op, tool, action string
		args             map[string]interface{}
	}{
		{"mpm_search_memories", "mpm_memory", "query", map[string]interface{}{"query": "alpha"}},
		{"mpm_get_memory", "mpm_memory", "show", map[string]interface{}{"id": "abc123"}},
		{"mpm_search_decisions", "mpm_decisions", "query", map[string]interface{}{"query": "bubblewrap"}},
		{"mpm_get_decision", "mpm_decisions", "show", map[string]interface{}{"id": "d1f845385cb31326"}},
		{"mpm_search_lessons", "mpm_lessons", "search", map[string]interface{}{"query": "audit"}},
	}
	for _, c := range cases {
		call, err := ValidateAndTranslate(c.op, c.args, cfg)
		if err != nil {
			t.Errorf("%s: unexpected error: %v", c.op, err)
			continue
		}
		if call.Tool != c.tool || call.Action != c.action {
			t.Errorf("%s: got %s/%s, want %s/%s", c.op, call.Tool, call.Action, c.tool, c.action)
		}
	}
}

func TestSearchPinsSafeBackendParams(t *testing.T) {
	cfg := testConfig()
	call, err := ValidateAndTranslate("mpm_search_memories", map[string]interface{}{"query": "x"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if call.Params["scope"] != "local" {
		t.Errorf("memory query scope must be pinned to local, got %v", call.Params["scope"])
	}
	if call.Params["projection"] != "summary" {
		t.Errorf("memory query projection must be pinned to summary, got %v", call.Params["projection"])
	}
}

func TestRefusals(t *testing.T) {
	cfg := testConfig()
	cases := []struct {
		name string
		op   string
		args map[string]interface{}
	}{
		{"unknown op", "mpm_system", map[string]interface{}{"action": "health_check"}},
		{"backend tool name as op", "mpm_memory", map[string]interface{}{"action": "query", "params": map[string]interface{}{"query": "x"}}},
		{"empty op", "", map[string]interface{}{}},
		{"unknown field", "mpm_search_memories", map[string]interface{}{"query": "x", "workspace": "/home/v/.mpm"}},
		{"action smuggle", "mpm_search_memories", map[string]interface{}{"query": "x", "action": "save"}},
		{"scope smuggle", "mpm_search_memories", map[string]interface{}{"query": "x", "scope": "all"}},
		{"projection smuggle", "mpm_search_memories", map[string]interface{}{"query": "x", "projection": "full"}},
		{"memoryId alias", "mpm_get_memory", map[string]interface{}{"memory_id": "abc", "memoryId": "abc"}},
		{"empty query", "mpm_search_memories", map[string]interface{}{"query": ""}},
		{"missing query", "mpm_search_memories", map[string]interface{}{}},
		{"non-string query", "mpm_search_memories", map[string]interface{}{"query": 42}},
		{"empty id", "mpm_get_memory", map[string]interface{}{"id": ""}},
		{"path traversal id", "mpm_get_memory", map[string]interface{}{"id": "../../etc/passwd"}},
		{"slash id", "mpm_get_memory", map[string]interface{}{"id": "a/b"}},
		{"space id", "mpm_get_memory", map[string]interface{}{"id": "a b"}},
		{"limit zero", "mpm_search_memories", map[string]interface{}{"query": "x", "limit": float64(0)}},
		{"limit over max", "mpm_search_memories", map[string]interface{}{"query": "x", "limit": float64(26)}},
		{"limit negative", "mpm_search_memories", map[string]interface{}{"query": "x", "limit": float64(-1)}},
		{"limit fractional", "mpm_search_memories", map[string]interface{}{"query": "x", "limit": 2.5}},
		{"limit string", "mpm_search_memories", map[string]interface{}{"query": "x", "limit": "10"}},
		{"oversized query", "mpm_search_memories", map[string]interface{}{"query": strings.Repeat("x", 301)}},
	}
	for _, c := range cases {
		if err := CheckQueryLength(c.args, cfg.Limits.MaxQueryChars); err == nil {
			if _, err := ValidateAndTranslate(c.op, c.args, cfg); err == nil {
				t.Errorf("%s: expected refusal, got acceptance", c.name)
			}
		}
	}
	// Oversized query must fail at the length gate itself.
	if err := CheckQueryLength(map[string]interface{}{"query": strings.Repeat("x", 301)}, cfg.Limits.MaxQueryChars); err == nil {
		t.Error("oversized query: expected length-gate refusal")
	}
}

func TestResolvePointerValidatesRecordID(t *testing.T) {
	cfg := testConfig()
	good := []string{"mpm://memory/abc123", "mpm://work/0123456789abcdef"}
	for _, uri := range good {
		if _, err := ValidateAndTranslate("omega_resolve_pointer", map[string]interface{}{"uri": uri}, cfg); err != nil {
			t.Errorf("valid pointer %q refused: %v", uri, err)
		}
	}
	bad := []string{"mpm://memory/../secret", "mpm://memory/abc/def", "mpm://decision/abc123", "mpm://memory/", "https://example.com/x"}
	for _, uri := range bad {
		if _, err := ValidateAndTranslate("omega_resolve_pointer", map[string]interface{}{"uri": uri}, cfg); err == nil {
			t.Errorf("invalid pointer %q accepted", uri)
		}
	}
}

func TestDefaultLimit(t *testing.T) {
	cfg := testConfig()
	call, err := ValidateAndTranslate("mpm_search_lessons", map[string]interface{}{"query": "x"}, cfg)
	if err != nil {
		t.Fatal(err)
	}
	if call.Params["limit"] != 10 {
		t.Errorf("default limit must be 10, got %v", call.Params["limit"])
	}
}
