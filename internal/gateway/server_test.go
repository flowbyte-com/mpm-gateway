package gateway

import (
	"context"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/client/transport"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/flowbyte-com/mpm-gateway/internal/audit"
	"github.com/flowbyte-com/mpm-gateway/internal/backend"
	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/testhelp"
)

const testBearer = "test-bearer-xyz"

// harness spins a real backend + HTTP gateway on loopback.
type harness struct {
	t      *testing.T
	be     *backend.Backend
	srv    *http.Server
	base   string
	audit  string
	client *client.Client
}

func newHarness(t *testing.T, mutate func(*config.Config)) *harness {
	t.Helper()
	if testing.Short() {
		t.Skip("integration: needs local pinned MPM backend (see INTEGRATION-TESTING.md)")
	}
	cfg, err := config.Load(testhelp.PilotConfigPath(t))
	if err != nil {
		t.Fatalf("load pilot config: %v", err)
	}
	if mutate != nil {
		mutate(cfg)
	}
	t.Setenv(cfg.Transports.HTTP.BearerTokenEnv, testBearer)
	auditPath := filepath.Join(t.TempDir(), "audit.log")
	cfg.Audit.Path = auditPath

	be, err := backend.New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	log, err := audit.Open(auditPath)
	if err != nil {
		t.Fatalf("audit open: %v", err)
	}
	gw := New(cfg, be, log, testBearer)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &http.Server{Handler: gw.HTTPHandler()}
	go func() { _ = srv.Serve(ln) }()

	h := &harness{t: t, be: be, srv: srv, base: "http://" + ln.Addr().String(), audit: auditPath}
	t.Cleanup(func() {
		shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(shut)
		_ = log.Close()
		_ = be.Close()
	})

	c, err := client.NewStreamableHttpClient(h.base+"/mcp",
		transport.WithHTTPHeaders(map[string]string{"Authorization": "Bearer " + testBearer}))
	if err != nil {
		t.Fatalf("mcp client: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	initReq := mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: "2025-06-18",
		Capabilities:    mcp.ClientCapabilities{},
		ClientInfo:      mcp.Implementation{Name: "gw-test", Version: "0"},
	}}
	if _, err := c.Initialize(ctx, initReq); err != nil {
		t.Fatalf("initialize: %v", err)
	}
	h.client = c
	t.Cleanup(func() { _ = c.Close() })
	return h
}

func (h *harness) call(tool string, args map[string]interface{}) *mcp.CallToolResult {
	h.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	res, err := h.client.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: tool, Arguments: args,
	}})
	if err != nil {
		h.t.Fatalf("CallTool %s: %v", tool, err)
	}
	return res
}

func resultText(t *testing.T, res *mcp.CallToolResult) string {
	t.Helper()
	if res.IsError {
		var sb strings.Builder
		for _, c := range res.Content {
			if tc, ok := c.(mcp.TextContent); ok {
				sb.WriteString(tc.Text)
			}
		}
		return "ISERROR:" + sb.String()
	}
	raw, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func TestListToolsExactlyFive(t *testing.T) {
	h := newHarness(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	res, err := h.client.ListTools(ctx, mcp.ListToolsRequest{})
	if err != nil {
		t.Fatalf("ListTools: %v", err)
	}
	want := map[string]bool{
		"mpm_search_memories": false, "mpm_get_memory": false,
		"mpm_search_decisions": false, "mpm_get_decision": false,
		"mpm_search_lessons": false,
	}
	for _, tl := range res.Tools {
		if _, ok := want[tl.Name]; !ok {
			t.Errorf("unexpected tool advertised: %q", tl.Name)
			continue
		}
		want[tl.Name] = true
	}
	for name, seen := range want {
		if !seen {
			t.Errorf("tool missing from ListTools: %q", name)
		}
	}
}

func TestEndToEndFixtures(t *testing.T) {
	h := newHarness(t, nil)
	fx := testhelp.Fixtures(t)
	cases := []struct {
		tool, wantID string
		args         map[string]interface{}
	}{
		{"mpm_search_memories", fx["mem_alpha"], map[string]interface{}{"query": "alpha"}},
		{"mpm_get_memory", fx["mem_bravo"], map[string]interface{}{"id": fx["mem_bravo"]}},
		{"mpm_search_decisions", fx["dec_isolation"], map[string]interface{}{"query": "bubblewrap"}},
		{"mpm_get_decision", fx["dec_pinning"], map[string]interface{}{"id": fx["dec_pinning"]}},
		{"mpm_search_lessons", fx["les_audit"], map[string]interface{}{"query": "audit"}},
	}
	for _, c := range cases {
		out := resultText(t, h.call(c.tool, c.args))
		if strings.HasPrefix(out, "ISERROR:") {
			t.Errorf("%s: unexpected error result: %s", c.tool, out)
			continue
		}
		if !strings.Contains(out, c.wantID) {
			t.Errorf("%s: fixture id %s not in result", c.tool, c.wantID)
		}
	}
}

func TestUnknownToolRefused(t *testing.T) {
	h := newHarness(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for _, name := range []string{"mpm_system", "mpm_memory", "mpm_work", "mpm_context"} {
		_, err := h.client.CallTool(ctx, mcp.CallToolRequest{Params: mcp.CallToolParams{
			Name: name, Arguments: map[string]interface{}{"action": "health_check"},
		}})
		if err == nil {
			t.Errorf("backend tool name %q must not be callable through the gateway", name)
		}
	}
}

func TestHTTPAuthEnforced(t *testing.T) {
	h := newHarness(t, nil)
	body := `{"jsonrpc":"2.0","id":1,"method":"ping","params":{}}`
	for _, hdr := range []map[string]string{nil, {"Authorization": "Bearer wrong"}} {
		req, _ := http.NewRequest("POST", h.base+"/mcp", strings.NewReader(body))
		for k, v := range hdr {
			req.Header.Set(k, v)
		}
		req.Header.Set("Content-Type", "application/json")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatalf("raw post: %v", err)
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		if resp.StatusCode != http.StatusUnauthorized {
			t.Errorf("expected 401 without valid bearer, got %d", resp.StatusCode)
		}
	}
}

func TestOversizedRequestRefused(t *testing.T) {
	h := newHarness(t, nil)
	big := strings.Repeat("x", 9000)
	res := h.call("mpm_search_memories", map[string]interface{}{"query": "ok", "pad": big})
	if !res.IsError {
		t.Error("oversized request: expected error result")
	}
}

func TestResponseCapFailsClosed(t *testing.T) {
	h := newHarness(t, func(c *config.Config) { c.Limits.MaxResponseBytes = 40 })
	res := h.call("mpm_search_memories", map[string]interface{}{"query": "alpha"})
	out := resultText(t, res)
	if !res.IsError || !strings.Contains(out, "too large") {
		t.Errorf("tiny response cap: expected too-large error result, got %s", out)
	}
}

func TestConcurrentCalls(t *testing.T) {
	h := newHarness(t, nil)
	var wg sync.WaitGroup
	errs := make(chan string, 8)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res := h.call("mpm_search_memories", map[string]interface{}{"query": "pilot"})
			if res.IsError {
				errs <- resultText(t, res)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for e := range errs {
		t.Errorf("concurrent call failed: %s", e)
	}
}

func TestAuditLogSane(t *testing.T) {
	h := newHarness(t, nil)
	fx := testhelp.Fixtures(t)
	h.call("mpm_search_memories", map[string]interface{}{"query": "alpha"})
	h.call("mpm_get_memory", map[string]interface{}{"id": "no-such-id"})
	raw, err := os.ReadFile(h.audit)
	if err != nil {
		t.Fatalf("read audit log: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 {
		t.Fatalf("expected >=2 audit lines, got %d", len(lines))
	}
	for _, ln := range lines {
		var e map[string]interface{}
		if err := json.Unmarshal([]byte(ln), &e); err != nil {
			t.Fatalf("audit line not JSON: %v", err)
		}
		for _, k := range []string{"ts", "req", "transport", "operation", "ok", "ms", "in_bytes", "out_bytes"} {
			if _, ok := e[k]; !ok {
				t.Errorf("audit line missing %q: %s", k, ln)
			}
		}
	}
	whole := string(raw)
	for _, leak := range []string{testBearer, "Verified mechanism", fx["mem_alpha"] + "content"} {
		if strings.Contains(whole, leak) {
			t.Errorf("audit log must not contain sensitive material %q", leak)
		}
	}
	// The refused get must be recorded as not-ok.
	foundNotOK := false
	for _, ln := range lines {
		if strings.Contains(ln, `"ok":false`) {
			foundNotOK = true
		}
	}
	if !foundNotOK {
		t.Error("refused call must be recorded ok:false")
	}
}

func TestShutdownRefusesNewConnections(t *testing.T) {
	h := newHarness(t, nil)
	shut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := h.srv.Shutdown(shut); err != nil {
		t.Fatalf("shutdown: %v", err)
	}
	conn, err := net.DialTimeout("tcp", h.base[len("http://"):], 2*time.Second)
	if err == nil {
		conn.Close()
		t.Error("expected connection refused after shutdown")
	}
}
