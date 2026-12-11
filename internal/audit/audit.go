// Package audit appends sanitised, bounded access records to a JSONL log.
//
// Logged: timestamp, request id, transport, operation, backend tool/action,
// outcome, latency, byte counts, error category.
// Never logged: credentials, memory/lesson/decision contents, query text,
// backend environment, raw backend payloads, raw error text, caller field
// names. Error values are a closed category allowlist — truncation is not
// redaction.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
	"unicode/utf8"
)

// Error categories. Entry.Error holds one of these (or the empty string on
// success) and nothing else. Callers must never pass err.Error(), query
// text, field names, or any other caller-/backend-controlled string here.
const (
	CategoryValidationFailed   = "validation_failed"
	CategoryBackendUnavailable = "backend_unavailable"
	CategoryResponseTooLarge   = "response_too_large"
	CategoryAuditFailed        = "audit_failed"
	CategoryRefused            = "refused"
	CategoryRequestTooLarge    = "request_too_large"
	CategoryEncodeFailed       = "encode_failed"
)

var categories = map[string]struct{}{
	CategoryValidationFailed:   {},
	CategoryBackendUnavailable: {},
	CategoryResponseTooLarge:   {},
	CategoryAuditFailed:        {},
	CategoryRefused:            {},
	CategoryRequestTooLarge:    {},
	CategoryEncodeFailed:       {},
}

// category maps any value onto the allowlist. Unrecognised values (raw
// backend errors, caller-supplied text, unknown names) become CategoryRefused
// so that nothing attacker-controlled can reach the log.
func category(s string) string {
	if s == "" {
		return ""
	}
	if _, ok := categories[s]; ok {
		return s
	}
	return CategoryRefused
}

const (
	// Every field is bounded before marshalling; this keeps a single write
	// small regardless of what a caller put in an Entry.
	maxFieldRunes = 128
	maxLineBytes  = 1024
)

func bounded(s string) string {
	if utf8.RuneCountInString(s) <= maxFieldRunes {
		return s
	}
	return string([]rune(s)[:maxFieldRunes])
}

// Entry is one audit record.
type Entry struct {
	TS          string `json:"ts"`
	Req         string `json:"req"`
	Transport   string `json:"transport"`
	Operation   string `json:"operation"`
	BackendTool string `json:"backend_tool"`
	BackendAct  string `json:"backend_action"`
	OK          bool   `json:"ok"`
	Ms          int64  `json:"ms"`
	InBytes     int    `json:"in_bytes"`
	OutBytes    int    `json:"out_bytes"`
	Error       string `json:"error,omitempty"`
}

// Logger is a concurrency-safe append-only log.
type Logger struct {
	mu   sync.Mutex
	f    *os.File
	path string
}

// noSymlinkPath refuses any symlink component in an absolute path, including
// the final component. Without this, an "outside pilot" destination can be
// selected by swapping a path component after configuration was validated.
func noSymlinkPath(abs string) error {
	cur := string(os.PathSeparator)
	for _, part := range strings.Split(abs, string(os.PathSeparator)) {
		if part == "" || part == "." {
			continue
		}
		cur = filepath.Join(cur, part)
		fi, err := os.Lstat(cur)
		if err != nil {
			if os.IsNotExist(err) {
				return nil // remaining components cannot contain a link yet
			}
			return fmt.Errorf("audit lstat %s: %w", cur, err)
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("audit: refusing symlink in destination path %s", cur)
		}
	}
	return nil
}

// Open creates or appends path as a 0600 regular file. Symlinks are refused
// at every component, the destination is re-checked through the opened
// descriptor, and the file is opened without following links or leaking the
// descriptor across exec (O_NOFOLLOW|O_CLOEXEC).
func Open(path string) (*Logger, error) {
	if path == "" {
		return nil, fmt.Errorf("audit: empty destination path")
	}
	if !filepath.IsAbs(path) {
		return nil, fmt.Errorf("audit: destination must be absolute, got %q", path)
	}
	abs := filepath.Clean(path)
	if err := noSymlinkPath(abs); err != nil {
		return nil, err
	}

	st, err := os.Lstat(abs)
	if err != nil && !os.IsNotExist(err) {
		return nil, fmt.Errorf("audit lstat %s: %w", abs, err)
	}
	if err == nil {
		if st.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("audit: refusing symlink destination %s", abs)
		}
		if !st.Mode().IsRegular() {
			return nil, fmt.Errorf("audit: refusing non-regular destination %s", abs)
		}
		if st.Mode().Perm() != 0600 {
			if err := os.Chmod(abs, 0600); err != nil {
				return nil, fmt.Errorf("audit chmod %s: %w", abs, err)
			}
		}
	}

	flags := os.O_APPEND | os.O_CREATE | os.O_WRONLY | syscall.O_NOFOLLOW | syscall.O_CLOEXEC
	f, err := os.OpenFile(abs, flags, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit open %s: %w", abs, err)
	}
	// Re-check through the descriptor: a path swap between lstat and open
	// cannot turn this into a non-regular file or a wider-mode file.
	fi, err := f.Stat()
	if err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit stat %s: %w", abs, err)
	}
	if !fi.Mode().IsRegular() {
		_ = f.Close()
		return nil, fmt.Errorf("audit: refusing non-regular destination %s", abs)
	}
	if err := f.Chmod(0600); err != nil {
		_ = f.Close()
		return nil, fmt.Errorf("audit chmod %s: %w", abs, err)
	}
	return &Logger{f: f, path: abs}, nil
}

// Path returns the canonical destination this logger was opened on.
func (l *Logger) Path() string {
	if l == nil {
		return ""
	}
	return l.path
}

// Record writes one entry and fsyncs. Failure to audit fails the request:
// callers must treat a Record error as fatal for that request. Error is
// normalised to the category allowlist before anything is written.
func (l *Logger) Record(e Entry) error {
	if l == nil || l.f == nil {
		return fmt.Errorf("audit: logger not open")
	}
	e.Error = category(e.Error)
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	e.TS = bounded(e.TS)
	e.Req = bounded(e.Req)
	e.Transport = bounded(e.Transport)
	e.Operation = bounded(e.Operation)
	e.BackendTool = bounded(e.BackendTool)
	e.BackendAct = bounded(e.BackendAct)
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit marshal: %w", err)
	}
	if len(line)+1 > maxLineBytes {
		return fmt.Errorf("audit: entry exceeds %d bytes", maxLineBytes)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("audit write: %w", err)
	}
	if faultAfterWrite() {
		return fmt.Errorf("audit write: injected test failure")
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("audit sync: %w", err)
	}
	if faultAfterSync() {
		return fmt.Errorf("audit sync: injected test failure")
	}
	return nil
}

// Close releases the log file.
func (l *Logger) Close() error {
	if l == nil {
		return nil
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.f == nil {
		return nil
	}
	err := l.f.Close()
	l.f = nil
	return err
}
