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
	if err := sandbox.Preflight(cfg); err != nil {
		return nil, err
	}
	// Seal the exact approved bytes once, inside the pilot boundary. All
	// spawns execute only this staged copy, never a mutable installed path.
	exec, err := sealed.Stage(cfg.Backend.Binary, cfg.Backend.SHA256, cfg.Backend.Workspace)
	if err != nil {
		return nil, fmt.Errorf("backend: seal executable: %w", err)
	}
	if err := sandbox.AssertProdInvisible(cfg); err != nil {
		return nil, fmt.Errorf("backend: %w", err)
	}
	return &Backend{
		cfg:     cfg,
		exec:    exec,
		timeout: time.Duration(cfg.Limits.BackendTimeoutMs) * time.Millisecond,
		sem:     make(chan struct{}, cfg.Limits.MaxConcurrency),
	}, nil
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
	req := mcp.CallToolRequest{Params: mcp.CallToolParams{
		Name: call.Tool,
		Arguments: map[string]interface{}{
			"action": call.Action,
			"params": call.Params,
		},
	}}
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
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client != nil && !b.broken {
		return b.client, b.gen, nil
	}
	if b.client != nil {
		_ = b.client.Close()
		b.client = nil
		b.broken = false
		b.gen++
	}
	// Re-verify the staged bytes immediately before every spawn/respawn.
	if _, err := sealed.Verify(b.exec.Path, b.cfg.Backend.SHA256); err != nil {
		b.broken = true
		return nil, 0, fmt.Errorf("backend: exec identity: %w", err)
	}
	env := sandbox.ChildEnv(b.cfg, "/workspace/home")
	argv, err := sandbox.ArgvForExecutable(b.cfg, env, b.exec.Path)
	if err != nil {
		return nil, 0, err
	}
	// argv[0] is bwrap; the rest are its arguments.
	c, err := client.NewStdioMCPClient(argv[0], []string{}, argv[1:]...)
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
