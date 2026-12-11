// Package backend owns the sandboxed mpm-mcp subprocess lifecycle.
//
// One persistent backend child per gateway process, spoken to as an MCP
// client over stdio. The child runs inside the bubblewrap boundary built
// by package sandbox: it can see the pinned binary, the pilot workspace,
// and nothing else. Failures are fail-closed: a dead or misbehaving
// backend produces errors, never bypasses, retries, or fallback data.
package backend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"sync"
	"time"

	"github.com/mark3labs/mcp-go/client"
	"github.com/mark3labs/mcp-go/mcp"

	"github.com/flowbyte-com/mpm-gateway/internal/config"
	"github.com/flowbyte-com/mpm-gateway/internal/policy"
	"github.com/flowbyte-com/mpm-gateway/internal/sandbox"
	"github.com/flowbyte-com/mpm-gateway/internal/sealed"
)

// Backend is a managed sandboxed mpm-mcp session.
type Backend struct {
	cfg     *config.Config
	timeout time.Duration
	sem     chan struct{}
	gate    chan struct{} // context-aware replacement for session mutex

	mu      sync.Mutex
	client  *client.Client
	started bool
	broken  bool
	exec    *sealed.Executable
	gen     uint64 // respawn generation; stale failure notices are ignored
}

// New validates the boundary, pins the binary identity, and prepares the
// session. It does not spawn the child until the first call (lazy start
// keeps doctor fast and avoids idle children).
func New(cfg *config.Config) (*Backend, error) {
	// Under the single outer boundary there is no nested isolator: both
	// processes are already confined by the launcher's bwrap namespace.
	if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") == "" {
		if err := sandbox.Preflight(cfg); err != nil {
			return nil, err
		}
	}
	// Under the trusted outer boundary the launcher already supplied the
	// sealed executable as /backend (copied from a locked memfd). Otherwise
	// stage it locally; never execute a mutable installed path.
	execPath := os.Getenv("MPM_GATEWAY_BACKEND")
	if execPath != "" {
		if _, err := sealed.Verify(execPath, cfg.Backend.SHA256); err != nil {
			return nil, fmt.Errorf("backend: outer-boundary executable: %w", err)
		}
	} else {
		staged, err := sealed.Stage(cfg.Backend.Binary, cfg.Backend.SHA256, cfg.Backend.Workspace)
		if err != nil {
			return nil, fmt.Errorf("backend: seal executable: %w", err)
		}
		execPath = staged.Path
	}
	exec := &sealed.Executable{Path: execPath, SHA256: cfg.Backend.SHA256}
	if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") == "" {
		if err := sandbox.AssertProdInvisible(cfg); err != nil {
			return nil, fmt.Errorf("backend: %w", err)
		}
	}
	return &Backend{
		cfg:     cfg,
		exec:    exec,
		timeout: time.Duration(cfg.Limits.BackendTimeoutMs) * time.Millisecond,
		sem:     make(chan struct{}, cfg.Limits.MaxConcurrency),
		gate:    bufferChan(1),
	}, nil
}

func bufferChan(n int) chan struct{} {
	c := make(chan struct{}, n)
	c <- struct{}{}
	return c
}

func digestFile(path string) (string, error) {
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	return hex.EncodeToString(h.Sum(nil)), nil
}

// Digest is the live digest of the pinned binary (for version/doctor).
func Digest(path string) (string, error) { return digestFile(path) }

// Call executes one translated policy operation against the backend.
func (b *Backend) Call(ctx context.Context, call policy.BackendCall) (interface{}, error) {
	// End-to-end deadline starts at request admission, not after queueing.
	ctx, cancel := context.WithTimeout(ctx, b.timeout)
	defer cancel()
	select {
	case b.sem <- struct{}{}:
		defer func() { <-b.sem }()
	case <-ctx.Done():
		return nil, fmt.Errorf("backend: overloaded or deadline exceeded: %w", ctx.Err())
	}

	c, gen, err := b.session(ctx)
	if err != nil {
		return nil, err
	}
	args := map[string]interface{}{}
	if call.Action == "" {
		// Tools without an action envelope (mpm_resolve) take flat params.
		for k, v := range call.Params {
			args[k] = v
		}
	} else {
		args["action"] = call.Action
		args["params"] = call.Params
	}
	req := mcp.CallToolRequest{Params: mcp.CallToolParams{Name: call.Tool, Arguments: args}}
	res, err := c.CallTool(ctx, req)
	if err != nil {
		b.markBroken(gen)
		return nil, fmt.Errorf("backend: call %s/%s failed: %w", call.Tool, call.Action, err)
	}
	if res == nil {
		b.markBroken(gen)
		return nil, fmt.Errorf("backend: call %s/%s returned no result", call.Tool, call.Action)
	}
	if res.IsError {
		return nil, fmt.Errorf("backend: %s/%s refused: %s", call.Tool, call.Action, firstText(res))
	}
	return res, nil
}

func firstText(res *mcp.CallToolResult) string {
	for _, c := range res.Content {
		if t, ok := c.(mcp.TextContent); ok {
			if len(t.Text) > 300 {
				return t.Text[:300] + "…(truncated)"
			}
			return t.Text
		}
	}
	return "(no text content)"
}

// session returns a live initialised client, spawning the child on first
// use and respawning after a recorded failure. A respawn never retries a
// mutation: every gateway operation is a fresh caller-driven request.
func (b *Backend) session(ctx context.Context) (*client.Client, uint64, error) {
	select {
	case <-b.gate:
		defer func() { b.gate <- struct{}{} }()
	case <-ctx.Done():
		return nil, 0, fmt.Errorf("backend: session wait cancelled: %w", ctx.Err())
	}
	if b.client != nil && !b.broken {
		return b.client, b.gen, nil
	}
	if b.client != nil {
		_ = b.client.Close()
		b.client = nil
		b.broken = false
		b.gen++
	}
	// Re-verify the sealed bytes immediately before every spawn/respawn.
	if _, err := sealed.Verify(b.exec.Path, b.cfg.Backend.SHA256); err != nil {
		b.broken = true
		return nil, 0, fmt.Errorf("backend: exec identity: %w", err)
	}
	env := sandbox.ChildEnv(b.cfg, "/workspace/home")
	var argv []string
	if os.Getenv("MPM_GATEWAY_BACKEND") != "" {
		// Single outer boundary: wrap the sealed backend with this binary's
		// bounded frame relay so mcp-go never buffers an unbounded line.
		self, err := os.Executable()
		if err != nil {
			return nil, 0, fmt.Errorf("backend: self path: %w", err)
		}
		argv = []string{self, "_frameguard", "--max", fmt.Sprint(b.cfg.Limits.MaxResponseBytes), "--", b.exec.Path}
	} else {
		var err error
		argv, err = sandbox.ArgvForExecutable(b.cfg, env, b.exec.Path)
		if err != nil {
			return nil, 0, err
		}
	}
	if os.Getenv("MPM_GATEWAY_WORKER_TOKEN") != "" {
		env["MPM_WORKSPACE"] = "/pilot"
		env["MPM_REQUIRED_DB_PATH"] = "/pilot/src/db/mpm.db"
		env["HOME"] = "/pilot"
	}
	var envList []string
	for _, k := range []string{"MPM_WORKSPACE", "MPM_REQUIRED_DB_PATH", "MPM_EXPOSE_ALL_TOOLS", "MPM_SESSION_ID", "MPM_PROVENANCE_FRAMEWORK", "HOME", "TMPDIR"} {
		envList = append(envList, k+"="+env[k])
	}
	c, err := client.NewStdioMCPClient(argv[0], envList, argv[1:]...)
	if err != nil {
		return nil, 0, fmt.Errorf("backend: spawn: %w", err)
	}
	initReq := mcp.InitializeRequest{Params: mcp.InitializeParams{
		ProtocolVersion: "2025-06-18",
		Capabilities:    mcp.ClientCapabilities{},
		ClientInfo:      mcp.Implementation{Name: "mpm-gateway", Version: "0.1.0"},
	}}
	if _, err := c.Initialize(ctx, initReq); err != nil {
		_ = c.Close()
		return nil, 0, fmt.Errorf("backend: initialize: %w", err)
	}
	b.client = c
	b.started = true
	return b.client, b.gen, nil
}

func (b *Backend) markBroken(gen uint64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	// A failure notice from an older session must not poison a newer one.
	if gen == b.gen {
		b.broken = true
	}
}

// Close terminates the backend child, if any.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil {
		err := b.client.Close()
		b.client = nil
		return err
	}
	return nil
}

// Started reports whether the child has ever been spawned.
func (b *Backend) Started() bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.started
}
