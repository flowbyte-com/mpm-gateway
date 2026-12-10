// Package audit appends sanitised, bounded access records to a JSONL log.
//
// Logged: timestamp, request id, transport, operation, backend tool/action,
// outcome, latency, byte counts, bounded error string.
// Never logged: credentials, memory/lesson/decision contents, query text,
// backend environment, raw backend payloads.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"sync"
	"time"
)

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
	mu sync.Mutex
	f  *os.File
}

// Open creates or appends path with mode 0600.
func Open(path string) (*Logger, error) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return nil, fmt.Errorf("audit open %s: %w", path, err)
	}
	return &Logger{f: f}, nil
}

// Record writes one entry and fsyncs. Failure to audit fails the request:
// callers must treat a Record error as fatal for that request.
func (l *Logger) Record(e Entry) error {
	if e.TS == "" {
		e.TS = time.Now().UTC().Format(time.RFC3339Nano)
	}
	if len(e.Error) > 300 {
		e.Error = e.Error[:300] + "…(truncated)"
	}
	line, err := json.Marshal(e)
	if err != nil {
		return fmt.Errorf("audit marshal: %w", err)
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if _, err := l.f.Write(append(line, '\n')); err != nil {
		return fmt.Errorf("audit write: %w", err)
	}
	if err := l.f.Sync(); err != nil {
		return fmt.Errorf("audit sync: %w", err)
	}
	return nil
}

// Close releases the log file.
func (l *Logger) Close() error { return l.f.Close() }
