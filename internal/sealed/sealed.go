// Package sealed pins the exact approved backend bytes into a private,
// sandbox-owned location before any execution. The gateway never binds a
// mutable installed-release path into its backend sandbox: it stages a
// verified copy under the pilot workspace and re-verifies the staged
// descriptor immediately before every spawn (including respawn).
package sealed

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// Executable describes the verified staging result.
type Executable struct {
	Path   string // absolute path of the staged binary
	SHA256 string // digest of the exact bytes staged
}

// Stage copies the configured backend binary into <workspace>/.mpm-gateway-seal,
// verifies the configured digest first, and refuses symlinks, non-regular
// sources, or any digest mismatch. The staged copy lives inside the pilot
// boundary, which the sandbox mounts read-only at /backend/mpm-mcp.
func Stage(backendPath, expectedSHA, workspace string) (*Executable, error) {
	if backendPath == "" || expectedSHA == "" || workspace == "" {
		return nil, fmt.Errorf("sealed: backend path, digest and workspace are required")
	}
	src, err := os.Lstat(backendPath)
	if err != nil {
		return nil, fmt.Errorf("sealed: stat backend: %w", err)
	}
	if !src.Mode().IsRegular() {
		return nil, fmt.Errorf("sealed: backend must be a regular file, not a symlink or device")
	}
	if sum, err := Verify(backendPath, expectedSHA); err != nil {
		return nil, fmt.Errorf("sealed: verify source: %w", err)
	} else if sum != expectedSHA {
		return nil, fmt.Errorf("sealed: source digest mismatch")
	}
	dir := filepath.Join(workspace, ".mpm-gateway-seal")
	if err := os.MkdirAll(dir, 0700); err != nil {
		return nil, fmt.Errorf("sealed: create seal dir: %w", err)
	}
	_ = os.Chmod(dir, 0700)
	dst := filepath.Join(dir, "mpm-mcp")
	in, err := os.Open(backendPath)
	if err != nil {
		return nil, err
	}
	defer in.Close()
	// Unlink any stale staged file so a readonly previous copy never blocks
	// re-staging; the seal directory itself is 0700 and pilot-confined.
	_ = os.Remove(dst)
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL|syscall.O_NOFOLLOW, 0500)
	if err != nil {
		return nil, fmt.Errorf("sealed: create staged binary: %w", err)
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return nil, fmt.Errorf("sealed: copy: %w", err)
	}
	if err := out.Chmod(0500); err != nil {
		out.Close()
		return nil, err
	}
	if err := out.Close(); err != nil {
		return nil, err
	}
	staged, err := Verify(dst, expectedSHA)
	if err != nil {
		return nil, err
	}
	return &Executable{Path: dst, SHA256: staged}, nil
}

// Verify re-opens the staged file by path with O_NOFOLLOW and digests it.
// Called immediately before each backend spawn; a mismatch fails closed.
func Verify(path, expectedSHA string) (string, error) {
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return "", fmt.Errorf("sealed: open staged executable: %w", err)
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() {
		return "", fmt.Errorf("sealed: staged executable is not a regular file")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != expectedSHA {
		return "", fmt.Errorf("sealed: staged executable changed (expected %s, found %s) — refusing to execute", expectedSHA, sum)
	}
	return sum, nil
}
