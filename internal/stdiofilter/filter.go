// Package stdiofilter provides a bounded, strict frame filter in front of
// the MCP stdio transport. All diagnostics and rejections go to stderr;
// stdout remains exclusively MCP protocol traffic.
package stdiofilter

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
)

// Errors returned by the filter are mapped to stable JSON-RPC codes.
const (
	codeOversize  = -32600
	codeMalformed = -32700
	codeStrict    = -32602
)

// readBoundedLine accumulates at most one byte beyond maxFrameBytes for a
// single newline-delimited frame and discards the remainder of an oversized
// frame without unbounded allocation. It returns the frame (without newline),
// an oversize flag and any terminal read error.
func readBoundedLine(in *bufio.Reader, maxFrameBytes int) ([]byte, bool, error) {
	line := make([]byte, 0, 4096)
	oversized := false
	for {
		chunk, err := in.ReadSlice('\n')
		if len(line)+len(chunk) > maxFrameBytes+1 {
			oversized = true
		} else {
			line = append(line, chunk...)
		}
		if err == bufio.ErrBufferFull {
			continue
		}
		if err != nil {
			return line, oversized, err
		}
		break
	}
	if n := len(line); n > 0 && line[n-1] == '\n' {
		line = line[:n-1]
	}
	if len(line) > maxFrameBytes {
		oversized = true
	}
	return line, oversized, nil
}

// Filter reads bounded lines from in, validates each JSON frame, and writes
// acceptable frames to the returned reader. Invalid frames produce a
// JSON-RPC error to out (normally stdout) and are never forwarded. An
// oversized frame is refused and discarded, but the channel stays usable:
// subsequent frames are still processed.
func Filter(in io.Reader, out io.Writer, maxFrameBytes int) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		br := bufio.NewReaderSize(in, 4096)
		for {
			line, oversized, err := readBoundedLine(br, maxFrameBytes)
			if oversized {
				writeError(out, frameID(line), codeOversize, "frame too large")
			} else if len(line) > 0 {
				if e := strictFrame(line); e != nil {
					writeError(out, frameID(line), codeStrict, e.Error())
				} else if _, werr := pw.Write(append(bytes.Clone(line), '\n')); werr != nil {
					return
				}
			}
			if err != nil {
				if err != io.EOF {
					writeError(out, nil, codeMalformed, "input read failure")
				}
				return
			}
		}
	}()
	return pr
}

// strictFrame rejects duplicate JSON object keys anywhere and explicit null
// values inside params.arguments (disallowed by the advertised schemas).
func strictFrame(line []byte) error {
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.UseNumber()
	var walk func(inArguments bool) error
	walk = func(inArguments bool) error {
		tok, err := dec.Token()
		if err != nil {
			return fmt.Errorf("malformed JSON")
		}
		switch t := tok.(type) {
		case json.Delim:
			if t == '{' {
				seen := map[string]bool{}
				for dec.More() {
					keyTok, err := dec.Token()
					if err != nil {
						return fmt.Errorf("malformed JSON")
					}
					key, ok := keyTok.(string)
					if !ok || seen[key] {
						return fmt.Errorf("duplicate JSON key")
					}
					seen[key] = true
					nextArgs := inArguments
					if key == "arguments" {
						nextArgs = true
					}
					if err := walk(nextArgs); err != nil {
						return err
					}
				}
				if _, err := dec.Token(); err != nil {
					return fmt.Errorf("malformed JSON")
				}
			} else if t == '[' {
				for dec.More() {
					if err := walk(inArguments); err != nil {
						return err
					}
				}
				if _, err := dec.Token(); err != nil {
					return fmt.Errorf("malformed JSON")
				}
			}
		case nil:
			if inArguments {
				return fmt.Errorf("explicit null is not permitted in arguments")
			}
		}
		return nil
	}
	if err := walk(false); err != nil {
		return err
	}
	if dec.More() {
		return fmt.Errorf("multiple JSON values in one frame")
	}
	return nil
}

func frameID(line []byte) interface{} {
	var m struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(line, &m) != nil || len(m.ID) == 0 {
		return nil
	}
	var v interface{}
	if json.Unmarshal(m.ID, &v) != nil {
		return nil
	}
	return v
}

func writeError(w io.Writer, id interface{}, code int, msg string) {
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]interface{}{"code": code, "message": msg},
	})
	fmt.Fprintln(w, string(b))
}

// Diagnostics go to stderr; kept here to make the split explicit.
func Diagnostics() *os.File { return os.Stderr }
