// Package policy is the gateway capability boundary.
//
// Exactly five read operations exist. Validation is strict: unknown tools,
// unknown fields, wrong types, and out-of-range values are refused before
// anything reaches the backend. Translation maps each gateway operation to
// one explicit (tool, action, params) backend call — the backend's full
// inventory is never exposed.
package policy

import (
	"fmt"
	"regexp"
	"sort"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
)

// BackendCall is one explicit backend invocation.
type BackendCall struct {
	Tool   string
	Action string
	Params map[string]interface{}
}

// Op describes a public gateway operation.
type Op struct {
	Name        string
	Description string
}

// Ops is the complete public surface. Nothing else exists.
var Ops = []Op{
	{Name: "mpm_search_memories", Description: "Search pilot memories (FTS, summary projection, bounded)."},
	{Name: "mpm_get_memory", Description: "Retrieve one pilot memory by exact ID (summary projection)."},
	{Name: "mpm_search_decisions", Description: "Search pilot decisions (FTS, bounded)."},
	{Name: "mpm_get_decision", Description: "Retrieve one pilot decision by exact ID."},
	{Name: "mpm_search_lessons", Description: "Search pilot lessons (FTS, summary projection, bounded)."},
}

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)

// ValidateAndTranslate checks args against the op schema and returns the
// single permitted backend call. args must be a JSON object decoded to
// map[string]interface{}.
func ValidateAndTranslate(op string, args map[string]interface{}, cfg *config.Config) (BackendCall, error) {
	if args == nil {
		args = map[string]interface{}{}
	}
	limit, err := validatedLimit(args, cfg)
	if err != nil {
		return BackendCall{}, err
	}
	switch op {
	case "mpm_search_memories":
		query, err := validatedQuery(takeOnly(args, "query", "limit"))
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_memory", Action: "query", Params: map[string]interface{}{
			"query": query, "limit": limit, "scope": "local", "projection": "summary",
		}}, nil
	case "mpm_get_memory":
		id, err := validatedID(takeOnly(args, "id"))
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_memory", Action: "show", Params: map[string]interface{}{
			"memory_id": id, "projection": "summary",
		}}, nil
	case "mpm_search_decisions":
		query, err := validatedQuery(takeOnly(args, "query", "limit"))
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_decisions", Action: "query", Params: map[string]interface{}{
			"query": query, "limit": limit,
		}}, nil
	case "mpm_get_decision":
		id, err := validatedID(takeOnly(args, "id"))
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_decisions", Action: "show", Params: map[string]interface{}{
			"id": id,
		}}, nil
	case "mpm_search_lessons":
		query, err := validatedQuery(takeOnly(args, "query", "limit"))
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_lessons", Action: "search", Params: map[string]interface{}{
			"query": query, "limit": limit, "projection": "summary",
		}}, nil
	default:
		return BackendCall{}, fmt.Errorf("unknown operation %q (allowed: %s)", op, allowedNames())
	}
}

func allowedNames() string {
	names := make([]string, 0, len(Ops))
	for _, o := range Ops {
		names = append(names, o.Name)
	}
	sort.Strings(names)
	s := ""
	for i, n := range names {
		if i > 0 {
			s += ", "
		}
		s += n
	}
	return s
}

// takeOnly returns args restricted to the named keys, refusing anything
// unexpected. Unknown fields are a hard error, not silently dropped.
func takeOnly(args map[string]interface{}, keys ...string) map[string]interface{} {
	allowed := map[string]bool{}
	for _, k := range keys {
		allowed[k] = true
	}
	out := map[string]interface{}{}
	for k, v := range args {
		if !allowed[k] {
			out["!unknown:"+k] = v
		} else {
			out[k] = v
		}
	}
	return out
}

func validatedQuery(args map[string]interface{}) (string, error) {
	for k := range args {
		if len(k) > 8 && k[:8] == "!unknown" {
			return "", fmt.Errorf("unknown field %q", k[9:])
		}
	}
	q, _ := args["query"].(string)
	if q == "" {
		return "", fmt.Errorf("query is required (1..N chars)")
	}
	return q, nil
}

func validatedID(args map[string]interface{}) (string, error) {
	for k := range args {
		if len(k) > 8 && k[:8] == "!unknown" {
			return "", fmt.Errorf("unknown field %q", k[9:])
		}
	}
	id, _ := args["id"].(string)
	if !idPattern.MatchString(id) {
		return "", fmt.Errorf("id must match [A-Za-z0-9_-]{1,128}")
	}
	return id, nil
}

func validatedLimit(args map[string]interface{}, cfg *config.Config) (int, error) {
	v, present := args["limit"]
	if !present || v == nil {
		return cfg.Limits.DefaultLimit, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, fmt.Errorf("limit must be an integer")
	}
	n := int(f)
	if n < 1 || n > cfg.Limits.MaxLimit {
		return 0, fmt.Errorf("limit out of range (1..%d)", cfg.Limits.MaxLimit)
	}
	return n, nil
}

// MaxQueryChars trims nothing — it enforces. Called by the transport layer
// before policy translation so oversized input never reaches validation.
func CheckQueryLength(args map[string]interface{}, max int) error {
	if q, ok := args["query"].(string); ok && len(q) > max {
		return fmt.Errorf("query exceeds %d chars", max)
	}
	return nil
}
