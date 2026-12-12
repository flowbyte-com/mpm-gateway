package stdiofilter

import (
	"bufio"
	"bytes"
	"io"
	"strings"
	"testing"
)

// TestOversizedFrameDoesNotKillChannel reproduces the joint-integration D-02
// defect: a 9 KiB frame over an 8 KiB cap was refused, but the scanner was
// left exhausted and the next valid frame timed out with a dead channel.
func TestOversizedFrameDoesNotKillChannel(t *testing.T) {
	valid1 := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`
	oversized := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"query":"` + strings.Repeat("x", 9000) + `"}}`
	valid2 := `{"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}`
	in := strings.Join([]string{valid1, oversized, valid2}, "\n") + "\n"

	var errOut bytes.Buffer
	filtered := Filter(strings.NewReader(in), &errOut, 8192)
	got, err := io.ReadAll(filtered)
	if err != nil {
		t.Fatalf("filtered read failed: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(string(got)), "\n")
	if len(lines) != 2 {
		t.Fatalf("forwarded %d frames, want 2: %q", len(lines), string(got))
	}
	if !strings.Contains(lines[0], `"id":1`) || !strings.Contains(lines[1], `"id":3`) {
		t.Fatalf("wrong frames forwarded: %q", lines)
	}
	errs := strings.Split(strings.TrimSpace(errOut.String()), "\n")
	if len(errs) != 1 || !strings.Contains(errs[0], `"code":-32600`) || !strings.Contains(errs[0], "frame too large") {
		t.Fatalf("expected one oversize error, got %q", errs)
	}
}

func TestMultipleOversizedFramesAreDiscarded(t *testing.T) {
	big := strings.Repeat("z", 20000)
	valid := `{"jsonrpc":"2.0","id":9,"method":"tools/list","params":{}}`
	in := big + "\n" + big + "\n" + valid + "\n"
	var errOut bytes.Buffer
	got, err := io.ReadAll(Filter(strings.NewReader(in), &errOut, 8192))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(errOut.String(), "frame too large") != 2 {
		t.Fatalf("oversize errors = %q", errOut.String())
	}
	if strings.TrimSpace(string(got)) != valid {
		t.Fatalf("valid frame not forwarded: %q", string(got))
	}
}

func TestStrictFrameAndNullRefusalStillWork(t *testing.T) {
	duplicate := `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"query":"a","query":"b"}}`
	nullArg := `{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"arguments":{"id":null}}}`
	var errOut bytes.Buffer
	got, err := io.ReadAll(Filter(strings.NewReader(duplicate+"\n"+nullArg+"\n"), &errOut, 8192))
	if err != nil || len(got) != 0 {
		t.Fatalf("invalid frames forwarded: %q (%v)", string(got), err)
	}
	if !strings.Contains(errOut.String(), "duplicate JSON key") || !strings.Contains(errOut.String(), "explicit null") {
		t.Fatalf("strict refusals missing: %q", errOut.String())
	}
}

func TestReadBoundedLineDoesNotGrowWithoutBound(t *testing.T) {
	br := bufio.NewReaderSize(strings.NewReader(strings.Repeat("q", 1_000_000)+"\n"), 4096)
	line, over, err := readBoundedLine(br, 1024)
	if !over || err != nil {
		t.Fatalf("oversized flag=%v err=%v", over, err)
	}
	if len(line) > 1025 {
		t.Fatalf("line grew to %d bytes", len(line))
	}
}
