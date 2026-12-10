// Package gateway builds the public MCP server shared by both transports.
//
// Five tools, one handler path, one policy, one backend adapter. A tool
// call is: size-check → strict unmarshal → policy translate → backend call
// → size-check → audit → respond. Anything else is refused.
package gateway

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"fmt"
	"net/http"
	"sync/atomic"
	"time"

	"github.com/mark3labs/mcp-go/mcp"
	"github.com/mark3labs/mcp-go/server"

	"github.com/flowbyte-com/mpm-gateway/internal/audit"
	"github.com/flowbyte-com/mpm-gateway/internal/backend"
	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/policy"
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
	return []mcp.Tool{
		mcp.NewToolWithRawSchema("mpm_search_memories", "Search pilot memories (read-only, bounded summaries).",
			strictSchema(map[string]interface{}{"query": queryProp, "limit": limitProp}, []string{"query"})),
		mcp.NewToolWithRawSchema("mpm_get_memory", "Retrieve one pilot memory by exact ID (read-only summary).",
			strictSchema(map[string]interface{}{"id": idProp}, []string{"id"})),
		mcp.NewToolWithRawSchema("mpm_search_decisions", "Search pilot decisions (read-only, bounded).",
			strictSchema(map[string]interface{}{"query": queryProp, "limit": limitProp}, []string{"query"})),
		mcp.NewToolWithRawSchema("mpm_get_decision", "Retrieve one pilot decision by exact ID (read-only).",
			strictSchema(map[string]interface{}{"id": idProp}, []string{"id"})),
		mcp.NewToolWithRawSchema("mpm_search_lessons", "Search pilot lessons (read-only, bounded summaries).",
			strictSchema(map[string]interface{}{"query": queryProp, "limit": limitProp}, []string{"query"})),
	}
}

// Server wires policy, backend, audit, and limits into an MCP server.
type Server struct {
	mcp    *server.MCPServer
	cfg    *config.Config
	be     *backend.Backend
	audit  *audit.Logger
	seq    int64
	bearer string
}

// New builds the gateway server. bearer is the expected HTTP bearer token
// (empty when HTTP is disabled).
func New(cfg *config.Config, be *backend.Backend, log *audit.Logger, bearer string) *Server {
	s := &Server{cfg: cfg, be: be, audit: log, bearer: bearer}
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

func (s *Server) handle(op string) server.ToolHandlerFunc {
	return func(ctx context.Context, req mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		start := time.Now()
		reqID := fmt.Sprintf("gw-%d", atomic.AddInt64(&s.seq, 1))
		transport := transportOf(ctx)

		rawArgs, _ := json.Marshal(req.Params.Arguments)
		if len(rawArgs) > s.cfg.Limits.MaxRequestBytes {
			s.record(transport, reqID, op, "", "", false, start, len(rawArgs), 0, "request too large")
			return mcp.NewToolResultError("request too large"), nil
		}
		args, ok := req.Params.Arguments.(map[string]interface{})
		if req.Params.Arguments != nil && !ok {
			s.record(transport, reqID, op, "", "", false, start, len(rawArgs), 0, "arguments must be an object")
			return mcp.NewToolResultError("arguments must be an object"), nil
		}
		if args == nil {
			args = map[string]interface{}{}
		}
		if err := policy.CheckQueryLength(args, s.cfg.Limits.MaxQueryChars); err != nil {
			s.record(transport, reqID, op, "", "", false, start, len(rawArgs), 0, err.Error())
			return mcp.NewToolResultError(err.Error()), nil
		}
		call, err := policy.ValidateAndTranslate(op, args, s.cfg)
		if err != nil {
			s.record(transport, reqID, op, "", "", false, start, len(rawArgs), 0, err.Error())
			return mcp.NewToolResultError(err.Error()), nil
		}
		res, err := s.be.Call(ctx, call)
		if err != nil {
			s.record(transport, reqID, op, call.Tool, call.Action, false, start, len(rawArgs), 0, err.Error())
			return mcp.NewToolResultError("backend unavailable: request refused"), nil
		}
		out, err := json.Marshal(map[string]interface{}{
			"success": true, "operation": op,
			"backend_tool": call.Tool, "backend_action": call.Action,
			"result": res,
		})
		if err != nil {
			s.record(transport, reqID, op, call.Tool, call.Action, false, start, len(rawArgs), 0, "encode result")
			return mcp.NewToolResultError("result encoding failed"), nil
		}
		if len(out) > s.cfg.Limits.MaxResponseBytes {
			s.record(transport, reqID, op, call.Tool, call.Action, false, start, len(rawArgs), len(out), "response too large")
			return mcp.NewToolResultError("response too large: refused (narrow the query)"), nil
		}
		s.record(transport, reqID, op, call.Tool, call.Action, true, start, len(rawArgs), len(out), "")
		return mcp.NewToolResultText(string(out)), nil
	}
}

func (s *Server) record(transport, req, op, tool, action string, ok bool, start time.Time, in, out int, errStr string) {
	_ = s.audit.Record(audit.Entry{
		Req: req, Transport: transport, Operation: op,
		BackendTool: tool, BackendAct: action,
		OK: ok, Ms: time.Since(start).Milliseconds(),
		InBytes: in, OutBytes: out, Error: errStr,
	})
}

// ServeStdio runs the loopback-process transport (local trust).
func (s *Server) ServeStdio(ctx context.Context) error {
	return server.ServeStdio(s.mcp)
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
