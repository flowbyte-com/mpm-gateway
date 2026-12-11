package backend

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/flowbyte-com/mpm-gateway/internal/policy"
)

// fixtureBinary writes an executable dash script, returning its path and
// sha256 for a pinned temp config.
func fixtureBinary(t *testing.T, body string) (string, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "probe-backend")
	if err := os.WriteFile(p, []byte("#!/usr/bin/dash\n"+body+"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return p, hex.EncodeToString(sum[:])
}

func TestBackendTerminatedDuringRequestFailsClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	bin, sum := fixtureBinary(t, "sleep 30")
	cfg := testConfig(t)
	cfg.Backend.Binary = bin
	cfg.Backend.SHA256 = sum
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	defer be.Close()

	call, err := policy.ValidateAndTranslate("mpm_search_memories", map[string]interface{}{"query": "x"}, testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
		defer cancel()
		_, err := be.Call(ctx, call)
		done <- err
	}()
	// The hang fixture never answers; the call is guaranteed in-flight.
	time.Sleep(2 * time.Second)
	if err := be.Close(); err != nil {
		t.Fatalf("close: %v", err)
	}
	select {
	case err := <-done:
		if err == nil {
			t.Error("terminated backend: expected fail-closed error, got success")
		}
	case <-time.After(15 * time.Second):
		t.Fatal("terminated backend: call hung after Close (must fail, not hang)")
	}
}

func TestBackendGarbageResponseFailsClosed(t *testing.T) {
	if testing.Short() {
		t.Skip("integration: needs sandbox")
	}
	bin, sum := fixtureBinary(t, "echo 'this is not json-rpc'\nexit 0")
	cfg := testConfig(t)
	cfg.Backend.Binary = bin
	cfg.Backend.SHA256 = sum
	be, err := New(cfg)
	if err != nil {
		t.Fatalf("backend New: %v", err)
	}
	defer be.Close()
	call, err := policy.ValidateAndTranslate("mpm_search_memories", map[string]interface{}{"query": "x"}, testConfig(t))
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if _, err := be.Call(ctx, call); err == nil {
		t.Error("garbage backend: expected fail-closed error")
	}
}
