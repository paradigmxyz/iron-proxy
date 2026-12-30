package mcp

import (
	"bufio"
	"bytes"
	"fmt"
	"io"
)

const (
	// maxSSELineBytes bounds a single SSE line (including its terminator) so a
	// newline-less upstream stream cannot exhaust memory.
	// A server may send a whole JSON-RPC message as one data line, so the cap
	// matches the one for application/json responses.
	maxSSELineBytes = maxMCPResponseBytes

	// maxSSEEventBytes bounds a single SSE event across all of its lines.
	maxSSEEventBytes = maxMCPResponseBytes
)

// sseEvent is one parsed SSE event. Lines other than data:/event:/id:/retry:
// are preserved verbatim under "extra" so re-emission produces a structurally
// identical event when the data payload is unchanged.
type sseEvent struct {
	// raw is the original event bytes (including the trailing blank-line
	// terminator) as read from the upstream. Preserved so events whose data
	// payload we do not rewrite can be passed through byte-for-byte.
	raw []byte

	// dataLines are the values of the "data:" fields, in order. Per the SSE
	// spec, multi-line data is concatenated with a single newline between
	// lines. dataLines is nil when the event has no data (e.g. a comment-only
	// keepalive).
	dataLines [][]byte

	// other holds the verbatim non-data lines (event:, id:, retry:, comments,
	// blank lines aside from the terminator) so we can re-emit them around a
	// rewritten data payload.
	other [][]byte
}

var utf8BOM = []byte{0xEF, 0xBB, 0xBF}

// stripLeadingBOM discards a single leading UTF-8 BOM (U+FEFF) from r if
// present, per the WHATWG EventSource decode step.
func stripLeadingBOM(r *bufio.Reader) {
	peek, err := r.Peek(len(utf8BOM))
	if err == nil && bytes.Equal(peek, utf8BOM) {
		_, _ = r.Discard(len(utf8BOM)) // bytes were just peeked successfully
	}
}

// readSSELine reads a single line terminated by CRLF, LF, or bare CR per the
// WHATWG SSE grammar. Returns the raw line bytes (including its terminator).
// Returns an error if the line exceeds maxSSELineBytes.
func readSSELine(r *bufio.Reader) ([]byte, error) {
	var line []byte
	for {
		b, err := r.ReadByte()
		if err != nil {
			return line, err
		}
		line = append(line, b)
		if b == '\n' {
			if len(line) > maxSSELineBytes {
				return nil, fmt.Errorf("mcp: sse line exceeds limit of %d bytes", maxSSELineBytes)
			}
			return line, nil
		}
		if b == '\r' {
			if next, peekErr := r.Peek(1); peekErr == nil && next[0] == '\n' {
				_, _ = r.ReadByte() // consume the peeked '\n'
				line = append(line, '\n')
			}
			if len(line) > maxSSELineBytes {
				return nil, fmt.Errorf("mcp: sse line exceeds limit of %d bytes", maxSSELineBytes)
			}
			return line, nil
		}
		if len(line) > maxSSELineBytes {
			return nil, fmt.Errorf("mcp: sse line exceeds limit of %d bytes", maxSSELineBytes)
		}
	}
}

// readSSEEvent reads a single SSE event terminated by a blank line from r.
// Returns io.EOF when no more events are available. Lines that are not in
// "key:value" form (e.g. malformed) are preserved under other.
func readSSEEvent(r *bufio.Reader) (*sseEvent, error) {
	var raw bytes.Buffer
	ev := &sseEvent{}
	gotAny := false
	for {
		line, err := readSSELine(r)
		if len(line) > 0 {
			if raw.Len()+len(line) > maxSSEEventBytes {
				return nil, fmt.Errorf("mcp: sse event exceeds limit of %d bytes", maxSSEEventBytes)
			}
			gotAny = true
			raw.Write(line)
		}
		if err != nil {
			if err == io.EOF {
				if gotAny {
					ev.raw = raw.Bytes()
					return ev, nil
				}
				return nil, io.EOF
			}
			return nil, err
		}

		trimmed := stripCRLF(line)
		// Blank line terminates an event.
		if len(trimmed) == 0 {
			ev.raw = raw.Bytes()
			return ev, nil
		}
		if len(trimmed) > 0 && trimmed[0] == ':' {
			// Comment line: preserve verbatim under other.
			ev.other = append(ev.other, append([]byte(nil), line...))
			continue
		}
		key, value := splitField(trimmed)
		if key == "data" {
			ev.dataLines = append(ev.dataLines, append([]byte(nil), value...))
			continue
		}
		ev.other = append(ev.other, append([]byte(nil), line...))
	}
}

// dataPayload returns the concatenated SSE data payload (lines joined with \n
// per the spec). Returns nil when the event has no data lines.
func (e *sseEvent) dataPayload() []byte {
	if len(e.dataLines) == 0 {
		return nil
	}
	if len(e.dataLines) == 1 {
		return e.dataLines[0]
	}
	return bytes.Join(e.dataLines, []byte{'\n'})
}

// rewriteData returns the bytes for the event with data: lines replaced by
// payload (split on newlines) while preserving non-data lines.
func (e *sseEvent) rewriteData(payload []byte) []byte {
	var buf bytes.Buffer
	for _, ln := range e.other {
		buf.Write(stripCRLF(ln))
		buf.WriteByte('\n')
	}
	if len(payload) > 0 {
		for _, ln := range bytes.Split(payload, []byte{'\n'}) {
			buf.WriteString("data: ")
			buf.Write(ln)
			buf.WriteByte('\n')
		}
	}
	buf.WriteByte('\n')
	return buf.Bytes()
}

func splitField(line []byte) (string, []byte) {
	idx := bytes.IndexByte(line, ':')
	if idx < 0 {
		return string(line), nil
	}
	key := string(line[:idx])
	value := line[idx+1:]
	if len(value) > 0 && value[0] == ' ' {
		value = value[1:]
	}
	return key, value
}

func stripCRLF(line []byte) []byte {
	for len(line) > 0 && (line[len(line)-1] == '\n' || line[len(line)-1] == '\r') {
		line = line[:len(line)-1]
	}
	return line
}
