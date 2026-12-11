// Package gateway builds the public MCP server shared by both transports.
//
// Five tools, one handler path, one policy, one backend adapter. A tool
// call is: size-check → strict unmarshal → policy translate → backend call
// → size-check → audit → respond. Anything else is refused. No result is
// returned unless its audit record was written successfully.
package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/flowbyte-com/mpm-gateway/internal/audit"
	"github.com/flowbyte-com/mpm-gateway/internal/backend"
	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/policy"
	"github.com/flowbyte-com/mpm-gateway/internal/stdiofilter"
)

// strictSchema builds a locked-down input schema: exact properties,
// required list, additionalProperties false.
func strictSchema(props map[string]interface{}, required []string) json.RawMessage {
	raw, _ := json.Marshal(map[string]interface{}{
		"type":                 "object",
		"properties":           props,
		"required":             required,
		"additionalProperties": false,
	})
	return raw
}

func strProp(desc string) map[string]interface{} {
	return map[string]interface{}{"type": "string", "description": desc}
}

// ToolDefs advertises the five operations with strict schemas.
func ToolDefs() []mcp.Tool {
	queryProp := strProp("Free-text query (1..N chars, bound by server limits).")
	limitProp := map[string]interface{}{"type": "integer", "minimum": 1, "description": "Max results (server clamps to its configured maximum)."}
	idProp := strProp("Exact record ID ([A-Za-z0-9_-]{1,128}).")
	// Annotations are descriptive metadata for the client, not a security
	// boundary and not a claim that the pilot database is physically immutable.
	ro, no, yes := true, false, true
	ann := mcp.ToolAnnotation{
		Title:        "Pilot knowledge retrieval (logical read scope)",
		ReadOnlyHint: &ro, DestructiveHint: &no,
		IdempotentHint: &yes, OpenWorldHint: &no,
	}
	tool := func(name, desc string, props map[string]interface{}, required []string) mcp.Tool {
		t := mcp.NewToolWithRawSchema(name, desc, strictSchema(props, required))
		t.Annotations = ann
		return t
	}
	return []mcp.Tool{
		tool("mpm_search_memories", "Search pilot memories (logical read, bounded summaries).",
			map[string]interface{}{"query": queryProp, "limit": limitProp}, []string{"query"}),
		tool("mpm_get_memory", "Retrieve one pilot memory by exact ID (logical read summary).",
			map[string]interface{}{"id": idProp}, []string{"id"}),
		tool("mpm_search_decisions", "Search pilot decisions (logical read, bounded).",
			map[string]interface{}{"query": queryProp, "limit": limitProp}, []string{"query"}),
		tool("mpm_get_decision", "Retrieve one pilot decision by exact ID (logical read).",
			map[string]interface{}{"id": idProp}, []string{"id"}),
		tool("mpm_search_lessons", "Search pilot lessons (logical read, bounded summaries).",
			map[string]interface{}{"query": queryProp, "limit": limitProp}, []string{"query"}),
	}
}

// Server wires policy, backend, audit, and limits into an MCP server.
type Server struct {
	mcp          *server.MCPServer
	cfg          *config.Config
	be           *backend.Backend
	audit        *audit.Logger
	auditRefused bool
	seq          int64
	bearer       string
}

// auditDestinationOK fails closed when the configured audit destination is
// not the one the logger was opened on, or when it points into the
// production workspace. The pilot must never write its audit trail there.
func auditDestinationOK(cfg *config.Config, log *audit.Logger) bool {
	if cfg == nil || log == nil || cfg.Audit.Path == "" || !filepath.IsAbs(cfg.Audit.Path) {
		return false
	}
	path := filepath.Clean(cfg.Audit.Path)
	if log.Path() != path {
		return false
	}
	prod := filepath.Clean(config.ProductionWorkspace)
	return path != prod && !strings.HasPrefix(path, prod+string(os.PathSeparator))
}

// New builds the gateway server. bearer is the expected HTTP bearer token
// (empty when HTTP is disabled).
func New(cfg *config.Config, be *backend.Backend, log *audit.Logger, bearer string) *Server {
	s := &Server{cfg: cfg, be: be, audit: log, bearer: bearer}
	if !auditDestinationOK(cfg, log) {
		// No usable audit destination: every request must fail closed.
		s.auditRefused = true
	}
	ms := server.NewMCPServer("mpm-gateway", "0.1.0",
		server.WithToolCapabilities(true),
	)
	for _, t := range ToolDefs() {
		tool := t
		ms.AddTool(tool, s.handle(tool.Name))
	}
	s.mcp = ms
	return s
}

// MCP exposes the underlying server for both transports.
func (s *Server) MCP() *server.MCPServer { return s.mcp }

const auditFailureMessage = "audit failure: request refused"

func auditFailureResult() (*mcp.CallToolResult, error) {
	return mcp.NewToolResultError(auditFailureMessage), nil
}

func (s *Server) handle(op string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		if s == nil || s.cfg == nil {
			return auditFailureResult()
		}
		start := time.Now()
		reqID := fmt.Sprintf("gw-%d", atomic.AddInt64(&s.seq, 1))
		transport := transportOf(ctx)

		rawArgs, _ := json.Marshal(req.Params.Arguments)
		if len(rawArgs) > s.cfg.Limits.MaxRequestBytes {
			return s.finish(transport, reqID, op, "", "", audit.CategoryRequestTooLarge,
				false, start, len(rawArgs), 0, "", "request too large")
		}
		args, ok := req.Params.Arguments.(map[string]interface{})
		if req.Params.Arguments != nil && !ok {
			return s.finish(transport, reqID, op, "", "", audit.CategoryValidationFailed,
				false, start, len(rawArgs), 0, "", "arguments must be an object")
		}
		if args == nil {
			args = map[string]interface{}{}
		}
		if err := policy.CheckQueryLength(args, s.cfg.Limits.MaxQueryChars); err != nil {
			return s.finish(transport, reqID, op, "", "", audit.CategoryValidationFailed,
				false, start, len(rawArgs), 0, "", err.Error())
		}
		call, err := policy.ValidateAndTranslate(op, args, s.cfg)
		if err != nil {
			return s.finish(transport, reqID, op, "", "", audit.CategoryValidationFailed,
				false, start, len(rawArgs), 0, "", err.Error())
		}
		res, err := s.be.Call(ctx, call)
		if ctxErr := ctx.Err(); ctxErr != nil {
			// Cancellation recognised at any point wins over a late backend
			// result: no knowledge is delivered.
			return s.finish(transport, reqID, op, call.Tool, call.Action,
				audit.CategoryRefused, false, start, len(rawArgs), 0, "", "request cancelled")
		}
		if err != nil {
			return s.finish(transport, reqID, op, call.Tool, call.Action, audit.CategoryBackendUnavailable,
				false, start, len(rawArgs), 0, "", "backend unavailable: request refused")
		}
		out, err := json.Marshal(map[string]interface{}{
			"success": true, "operation": op,
			"backend_tool": call.Tool, "backend_action": call.Action,
			"result": res,
		})
		if err != nil {
			return s.finish(transport, reqID, op, call.Tool, call.Action, audit.CategoryEncodeFailed,
				false, start, len(rawArgs), 0, "", "result encoding failed")
		}
		if len(out) > s.cfg.Limits.MaxResponseBytes {
			return s.finish(transport, reqID, op, call.Tool, call.Action, audit.CategoryResponseTooLarge,
				false, start, len(rawArgs), len(out), "", "response too large: refused (narrow the query)")
		}
		return s.finish(transport, reqID, op, call.Tool, call.Action, "",
			true, start, len(rawArgs), len(out), string(out), "")
	}
}

// finish is the single exit path for every request. It writes the audit
// record first; a success result is only possible when that write succeeded.
// category is an allowlisted audit category, never an error string — raw
// backend text and caller-controlled names/queries never reach the log.
func (s *Server) finish(transport, req, op, tool, action, category string, ok bool, start time.Time, in, out int, success, refusal string) (*mcp.CallToolResult, error) {
	if err := s.record(transport, req, op, tool, action, category, ok, start, in, out); err != nil {
		// Best effort: leave an audit_failed trace if the first write was
		// transiently broken. The request is refused either way.
		_ = s.record(transport, req, op, tool, action, audit.CategoryAuditFailed, false, start, in, out)
		return auditFailureResult()
	}
	if ok {
		return mcp.NewToolResultText(success), nil
	}
	return mcp.NewToolResultError(refusal), nil
}

func (s *Server) record(transport, req, op, tool, action, category string, ok bool, start time.Time, in, out int) error {
	if s.auditRefused || s.audit == nil {
		return fmt.Errorf("audit unavailable for request %s", req)
	}
	return s.audit.Record(audit.Entry{
		Req: req, Transport: transport, Operation: op,
		BackendTool: tool, BackendAct: action,
		OK: ok, Ms: time.Since(start).Milliseconds(),
		InBytes: in, OutBytes: out, Error: category,
	})
}

// ServeStdio runs the loopback-process transport (local trust).
func (s *Server) ServeStdio(ctx context.Context) error {
	// Bounded, strict framing before any MCP JSON decoding. Diagnostics and
	// protocol errors go to stdout only as valid JSON-RPC; startup logs on stderr.
	filtered := stdiofilter.Filter(os.Stdin, os.Stdout, s.cfg.Limits.MaxRequestBytes)
	ss := server.NewStdioServer(s.mcp)
	return ss.Listen(ctx, filtered, os.Stdout)
}

// HTTPHandler returns the Streamable-HTTP handler at /mcp behind bearer
// auth. Non-loopback binding is refused by config validation, not here.
func (s *Server) HTTPHandler() http.Handler {
	mux := http.NewServeMux()
	hs := server.NewStreamableHTTPServer(s.mcp, server.WithEndpointPath("/mcp"))
	mux.Handle("/mcp", s.withBearer(hs))
	return mux
}

func (s *Server) withBearer(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if s.bearer == "" {
			http.Error(w, "http auth not configured", http.StatusInternalServerError)
			return
		}
		got := r.Header.Get("Authorization")
		want := "Bearer " + s.bearer
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(want)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="mpm-gateway"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(w, r.WithContext(withTransport(r.Context(), "http")))
	})
}

// transportOf reads the transport label stashed in the request context.
func transportOf(ctx context.Context) string {
	if v, ok := ctx.Value(transportKey{}).(string); ok && v != "" {
		return v
	}
	return "stdio"
}

type transportKey struct{}

func withTransport(ctx context.Context, t string) context.Context {
	return context.WithValue(ctx, transportKey{}, t)
}
