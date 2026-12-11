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
	"strings"
)

// Errors returned by the filter are mapped to stable JSON-RPC codes.
const (
	codeOversize  = -32600
	codeMalformed = -32700
	codeStrict    = -32602
)

// Filter reads bounded lines from in, validates each JSON frame, and writes
// acceptable frames to the returned reader. Invalid frames produce a
// JSON-RPC error to out (normally stdout) and are never forwarded.
func Filter(in io.Reader, out io.Writer, maxFrameBytes int) io.Reader {
	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		sc := bufio.NewScanner(in)
		sc.Buffer(make([]byte, 4096), maxFrameBytes)
		for sc.Scan() {
			line := sc.Bytes()
			if len(line) > maxFrameBytes {
				writeError(out, nil, codeOversize, "frame too large")
				continue
			}
			if err := strictFrame(line); err != nil {
				id := frameID(line)
				writeError(out, id, codeStrict, err.Error())
				continue
			}
			if _, err := pw.Write(append(bytes.Clone(line), '\n')); err != nil {
				return
			}
		}
		if err := sc.Err(); err != nil {
			if strings.Contains(err.Error(), "too long") {
				writeError(out, nil, codeOversize, "frame too large")
			} else {
				writeError(out, nil, codeMalformed, "input read failure")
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
	depthArgs := 0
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
	_ = depthArgs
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
