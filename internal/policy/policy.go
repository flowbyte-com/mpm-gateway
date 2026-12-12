// Package policy is the gateway capability boundary.
//
// Exactly the approved read operations exist. Validation is strict: unknown
// tools, unknown fields, wrong types, and out-of-range values are refused
// before anything reaches the backend. Translation maps each gateway
// operation to one explicit (tool, action, params) backend call.
package policy

import (
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
)

// BackendCall is one explicit backend invocation.
type BackendCall struct {
	Tool   string
	Action string
	Params map[string]interface{}
}

// Op describes a public gateway operation and its strict input schema.
type Op struct {
	Name          string
	Description   string
	BackendTool   string
	BackendAction string
	Props         map[string]interface{}
	Required      []string
}

func strProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc}
}

func intProp(desc string, min, max int) map[string]interface{} {
	return map[string]interface{}{"type": "integer", "description": desc, "minimum": min, "maximum": max}
}

func enumProp(desc string, values ...string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc, "enum": values}
}

func boolProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "boolean", "description": desc}
}

func queryProps() map[string]interface{} {
	return map[string]interface{}{
		"query": strProp("Bounded free-text query (1..N chars)."),
		"limit": intProp("Maximum results (1..25).", 1, 25),
	}
}

var (
	idPattern       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
	recordIDPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,128}$`)
)

// Ops is the complete approved B1 surface. No writes, no passthrough, no
// correspondence or skill-authoring mutation is present.
var Ops = []Op{
	{Name: "mpm_search_memories", Description: "Search pilot or authorised institutional memories (summary).", BackendTool: "mpm_memory", BackendAction: "query", Props: queryProps(), Required: []string{"query"}},
	{Name: "mpm_get_memory", Description: "Retrieve one memory by exact ID (summary).", BackendTool: "mpm_memory", BackendAction: "show", Props: map[string]interface{}{"id": strProp("Exact record ID.")}, Required: []string{"id"}},
	{Name: "mpm_search_decisions", Description: "Search institutional decisions (bounded).", BackendTool: "mpm_decisions", BackendAction: "query", Props: queryProps(), Required: []string{"query"}},
	{Name: "mpm_get_decision", Description: "Retrieve one decision by exact ID.", BackendTool: "mpm_decisions", BackendAction: "show", Props: map[string]interface{}{"id": strProp("Exact record ID.")}, Required: []string{"id"}},
	{Name: "mpm_search_lessons", Description: "Search trusted lessons (summary).", BackendTool: "mpm_lessons", BackendAction: "search", Props: queryProps(), Required: []string{"query"}},
	{Name: "omega_get_context", Description: "Read operator directives (non-consuming).", BackendTool: "mpm_context", BackendAction: "read_directives", Props: map[string]interface{}{}, Required: []string{}},
	{Name: "omega_list_theories", Description: "List theories by status.", BackendTool: "mpm_theories", BackendAction: "list", Props: map[string]interface{}{"status": enumProp("Theory status filter.", "pending", "all")}, Required: []string{}},
	{Name: "omega_get_theory", Description: "Retrieve one theory by exact ID.", BackendTool: "mpm_theories", BackendAction: "show", Props: map[string]interface{}{"id": strProp("Exact record ID.")}, Required: []string{"id"}},
	{Name: "omega_list_evidence", Description: "List evidence attached to one typed artifact.", BackendTool: "mpm_evidence", BackendAction: "list", Props: map[string]interface{}{"artifact_id": strProp("Exact artifact ID."), "artifact_type": enumProp("Artifact type.", "memory", "theory", "decision", "lesson", "work")}, Required: []string{"artifact_id", "artifact_type"}},
	{Name: "omega_search_references", Description: "Search the reference corpus.", BackendTool: "mpm_references", BackendAction: "search", Props: queryProps(), Required: []string{"query"}},
	{Name: "omega_get_reference", Description: "Read one reference document by ID.", BackendTool: "mpm_references", BackendAction: "read", Props: map[string]interface{}{"id": strProp("Reference document ID.")}, Required: []string{"id"}},
	{Name: "omega_list_work", Description: "List work items by status/visibility.", BackendTool: "mpm_work", BackendAction: "list", Props: map[string]interface{}{"limit": intProp("Maximum results.", 1, 50), "status": enumProp("Lifecycle status.", "open", "done", "cancelled", "all"), "visibility": enumProp("Operational view.", "active", "archived", "all")}, Required: []string{}},
	{Name: "omega_get_work", Description: "Retrieve one work item by exact ID.", BackendTool: "mpm_work", BackendAction: "show", Props: map[string]interface{}{"id": strProp("Exact work ID.")}, Required: []string{"id"}},
	{Name: "omega_assignment_inbox", Description: "List assignments addressed to Omega.", BackendTool: "mpm_assignment", BackendAction: "inbox", Props: map[string]interface{}{"limit": intProp("Maximum results.", 1, 50)}, Required: []string{}},
	{Name: "omega_assignment_show", Description: "Retrieve one assignment by exact ID.", BackendTool: "mpm_assignment", BackendAction: "show", Props: map[string]interface{}{"id": strProp("Exact assignment ID.")}, Required: []string{"id"}},
	{Name: "omega_handoff_list", Description: "List handoffs without consuming them.", BackendTool: "mpm_handoff", BackendAction: "list", Props: map[string]interface{}{"limit": intProp("Maximum results.", 1, 50), "unread": boolProp("Only unread handoffs.")}, Required: []string{}},
	{Name: "omega_handoff_read", Description: "Read a handoff without marking it read.", BackendTool: "mpm_handoff", BackendAction: "read", Props: map[string]interface{}{"id": strProp("Exact handoff ID (empty means latest).")}, Required: []string{}},
	{Name: "omega_resolve_pointer", Description: "Resolve a bounded mpm:// pointer.", BackendTool: "mpm_resolve", BackendAction: "resolve", Props: map[string]interface{}{"uri": strProp("mpm://memory|work|lesson|theory|blob/<id>"), "max_bytes": intProp("Bounded materialisation ceiling.", 1, 65536)}, Required: []string{"uri"}},
}

var opByName = func() map[string]Op {
	m := make(map[string]Op, len(Ops))
	for _, o := range Ops {
		m[o.Name] = o
	}
	return m
}()

func allowedNames() string {
	names := make([]string, 0, len(Ops))
	for _, o := range Ops {
		names = append(names, o.Name)
	}
	sort.Strings(names)
	return strings.Join(names, ", ")
}

// takeOnly returns args restricted to named keys, marking unknown keys so
// they can be refused with a stable message.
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

func rejectUnknown(args map[string]interface{}) error {
	for k := range args {
		if strings.HasPrefix(k, "!unknown:") {
			return fmt.Errorf("unknown field %q", strings.TrimPrefix(k, "!unknown:"))
		}
	}
	return nil
}

func validatedQuery(args map[string]interface{}) (string, error) {
	if err := rejectUnknown(args); err != nil {
		return "", err
	}
	q, _ := args["query"].(string)
	if q == "" {
		return "", fmt.Errorf("query is required (1..N chars)")
	}
	return q, nil
}

func validatedID(args map[string]interface{}, key string) (string, error) {
	if err := rejectUnknown(args); err != nil {
		return "", err
	}
	id, _ := args[key].(string)
	if !idPattern.MatchString(id) {
		return "", fmt.Errorf("id must match [A-Za-z0-9_-]{1,128}")
	}
	return id, nil
}

func validatedLimit(args map[string]interface{}, cfg *config.Config, max int) (int, error) {
	v, present := args["limit"]
	if !present || v == nil {
		return cfg.Limits.DefaultLimit, nil
	}
	f, ok := v.(float64)
	if !ok || f != float64(int(f)) {
		return 0, fmt.Errorf("limit must be an integer")
	}
	n := int(f)
	if n < 1 || n > max {
		return 0, fmt.Errorf("limit out of range (1..%d)", max)
	}
	return n, nil
}

func validatedEnum(args map[string]interface{}, key string, allowed ...string) (string, error) {
	v, ok := args[key]
	if !ok || v == nil {
		return "", nil
	}
	s, ok := v.(string)
	if !ok {
		return "", fmt.Errorf("%s must be a string", key)
	}
	for _, a := range allowed {
		if s == a {
			return s, nil
		}
	}
	return "", fmt.Errorf("%s out of range", key)
}

// ValidateAndTranslate checks args against the op schema and returns the
// single permitted backend call. Unknown operations and sibling actions are
// refused before any backend call.
func ValidateAndTranslate(op string, args map[string]interface{}, cfg *config.Config) (BackendCall, error) {
	o, known := opByName[op]
	if !known || cfg == nil {
		return BackendCall{}, fmt.Errorf("unknown operation %q (allowed: %s)", op, allowedNames())
	}
	if args == nil {
		args = map[string]interface{}{}
	}
	switch op {
	case "mpm_search_memories", "mpm_search_decisions", "mpm_search_lessons", "omega_search_references":
		a := takeOnly(args, "query", "limit")
		q, err := validatedQuery(a)
		if err != nil {
			return BackendCall{}, err
		}
		limit, err := validatedLimit(a, cfg, cfg.Limits.MaxLimit)
		if err != nil {
			return BackendCall{}, err
		}
		params := map[string]interface{}{"query": q, "limit": limit}
		switch op {
		case "mpm_search_memories":
			params["scope"], params["projection"] = "local", "summary"
		case "mpm_search_lessons":
			params["projection"] = "summary"
		}
		return BackendCall{Tool: o.BackendTool, Action: o.BackendAction, Params: params}, nil
	case "mpm_get_memory":
		id, err := validatedID(takeOnly(args, "id"), "id")
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_memory", Action: "show", Params: map[string]interface{}{"memory_id": id, "projection": "summary"}}, nil
	case "mpm_get_decision":
		id, err := validatedID(takeOnly(args, "id"), "id")
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_decisions", Action: "show", Params: map[string]interface{}{"id": id}}, nil
	case "omega_get_context":
		a := takeOnly(args)
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_context", Action: "read_directives", Params: map[string]interface{}{}}, nil
	case "omega_list_theories":
		a := takeOnly(args, "status")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		status, err := validatedEnum(a, "status", "pending", "all")
		if err != nil {
			return BackendCall{}, err
		}
		if status == "" {
			status = "pending"
		}
		return BackendCall{Tool: "mpm_theories", Action: "list", Params: map[string]interface{}{"status": status}}, nil
	case "omega_get_theory":
		id, err := validatedID(takeOnly(args, "id"), "id")
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_theories", Action: "show", Params: map[string]interface{}{"id": id}}, nil
	case "omega_list_evidence":
		a := takeOnly(args, "artifact_id", "artifact_type")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		id, err := validatedID(map[string]interface{}{"id": a["artifact_id"]}, "id")
		if err != nil {
			return BackendCall{}, err
		}
		typ, err := validatedEnum(a, "artifact_type", "memory", "theory", "decision", "lesson", "work")
		if err != nil || typ == "" {
			return BackendCall{}, fmt.Errorf("artifact_type is required")
		}
		return BackendCall{Tool: "mpm_evidence", Action: "list", Params: map[string]interface{}{"artifact_id": id, "artifact_type": typ}}, nil
	case "omega_get_reference":
		id, err := validatedID(takeOnly(args, "id"), "id")
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_references", Action: "read", Params: map[string]interface{}{"id": id}}, nil
	case "omega_list_work":
		a := takeOnly(args, "limit", "status", "visibility")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		limit, err := validatedLimit(a, cfg, 50)
		if err != nil {
			return BackendCall{}, err
		}
		status, err := validatedEnum(a, "status", "open", "done", "cancelled", "all")
		if err != nil {
			return BackendCall{}, err
		}
		if status == "" {
			status = "open"
		}
		vis, err := validatedEnum(a, "visibility", "active", "archived", "all")
		if err != nil {
			return BackendCall{}, err
		}
		if vis == "" {
			vis = "active"
		}
		return BackendCall{Tool: "mpm_work", Action: "list", Params: map[string]interface{}{"limit": limit, "status": status, "visibility": vis}}, nil
	case "omega_get_work", "omega_assignment_show":
		id, err := validatedID(takeOnly(args, "id"), "id")
		if err != nil {
			return BackendCall{}, err
		}
		key := "work_id"
		if op == "omega_assignment_show" {
			key = "id"
		}
		return BackendCall{Tool: o.BackendTool, Action: o.BackendAction, Params: map[string]interface{}{key: id}}, nil
	case "omega_assignment_inbox":
		a := takeOnly(args, "limit")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		limit, err := validatedLimit(a, cfg, 50)
		if err != nil {
			return BackendCall{}, err
		}
		return BackendCall{Tool: "mpm_assignment", Action: "inbox", Params: map[string]interface{}{
			"recipient": cfg.Identity.Address, "project_id": cfg.Identity.ProjectID, "limit": limit,
		}}, nil
	case "omega_handoff_list":
		a := takeOnly(args, "limit", "unread")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		limit, err := validatedLimit(a, cfg, 50)
		if err != nil {
			return BackendCall{}, err
		}
		params := map[string]interface{}{"limit": limit}
		if v, ok := a["unread"]; ok {
			b, ok := v.(bool)
			if !ok {
				return BackendCall{}, fmt.Errorf("unread must be a boolean")
			}
			params["unread"] = b
		}
		return BackendCall{Tool: "mpm_handoff", Action: "list", Params: params}, nil
	case "omega_handoff_read":
		a := takeOnly(args, "id")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		params := map[string]interface{}{"mark_read": false}
		if v, ok := a["id"]; ok && v != nil {
			id, ok := v.(string)
			if !ok || !idPattern.MatchString(id) {
				return BackendCall{}, fmt.Errorf("id must match [A-Za-z0-9_-]{1,128}")
			}
			params["handoff_id"] = id
		}
		return BackendCall{Tool: "mpm_handoff", Action: "read", Params: params}, nil
	case "omega_resolve_pointer":
		a := takeOnly(args, "uri", "max_bytes")
		if err := rejectUnknown(a); err != nil {
			return BackendCall{}, err
		}
		uri, _ := a["uri"].(string)
		parts := strings.Split(strings.TrimPrefix(uri, "mpm://"), "/")
		kind := ""
		if strings.HasPrefix(uri, "mpm://") && len(parts) == 2 {
			kind = parts[0]
		}
		allowedKind := kind == "memory" || kind == "work" || kind == "lesson" || kind == "theory" || kind == "blob"
		if !allowedKind || !recordIDPattern.MatchString(parts[1]) {
			return BackendCall{}, fmt.Errorf("uri must be an allowlisted mpm:// pointer with a valid record id")
		}
		maxBytes := 32768
		if v, ok := a["max_bytes"]; ok && v != nil {
			f, ok := v.(float64)
			if !ok || f != float64(int(f)) || int(f) < 1 || int(f) > 65536 {
				return BackendCall{}, fmt.Errorf("max_bytes out of range (1..65536)")
			}
			maxBytes = int(f)
		}
		return BackendCall{Tool: "mpm_resolve", Action: "", Params: map[string]interface{}{"uri": uri, "max_bytes": maxBytes, "full": false}}, nil
	default:
		return BackendCall{}, fmt.Errorf("unknown operation %q (allowed: %s)", op, allowedNames())
	}
}

// CheckQueryLength enforces the configured bound before translation.
func CheckQueryLength(args map[string]interface{}, max int) error {
	if q, ok := args["query"].(string); ok && len(q) > max {
		return fmt.Errorf("query exceeds %d chars", max)
	}
	return nil
}
