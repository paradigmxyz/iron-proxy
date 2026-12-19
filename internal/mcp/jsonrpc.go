package mcp

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"unicode"
	"unicode/utf8"
)

// MCP JSON-RPC method names that the policy handles structurally.
const (
	MethodToolsCall = "tools/call"
	MethodToolsList = "tools/list"
)

// rpcMessage is a permissive view of a JSON-RPC 2.0 message. A message is a
// request when Method is set, a response otherwise. ID is a raw message so we
// preserve numeric/string/null distinctions when echoing it back.
type rpcMessage struct {
	JSONRPC string          `json:"jsonrpc,omitempty"`
	ID      json.RawMessage `json:"id,omitempty"`
	Method  string          `json:"method,omitempty"`
	Params  json.RawMessage `json:"params,omitempty"`
	Result  json.RawMessage `json:"result,omitempty"`
	Error   *rpcError       `json:"error,omitempty"`
}

type rpcError struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"data,omitempty"`
}

// errMalformedJSONRPC indicates the body did not parse as a JSON-RPC message
// or batch.
var errMalformedJSONRPC = errors.New("malformed JSON-RPC")

// decodeJSONRPC parses a request body that may be a single JSON-RPC message
// or a batch (array). Returns the messages and a bool indicating whether the
// input was a batch.
func decodeJSONRPC(body []byte) ([]rpcMessage, bool, error) {
	trimmed := bytes.TrimSpace(body)
	if len(trimmed) == 0 {
		return nil, false, errMalformedJSONRPC
	}
	if err := checkObjectKeys(trimmed); err != nil {
		return nil, trimmed[0] == '[', fmt.Errorf("%w: %v", errMalformedJSONRPC, err)
	}
	if trimmed[0] == '[' {
		var batch []rpcMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil, true, fmt.Errorf("%w: %v", errMalformedJSONRPC, err)
		}
		if len(batch) == 0 {
			return nil, true, errMalformedJSONRPC
		}
		return batch, true, nil
	}
	var single rpcMessage
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, false, fmt.Errorf("%w: %v", errMalformedJSONRPC, err)
	}
	return []rpcMessage{single}, false, nil
}

// knownMessageKeys and knownParamsKeys map folded key names to their canonical
// JSON-RPC / MCP spellings. encoding/json matches struct fields
// case-insensitively, whereas most JSON-RPC servers match case-sensitively;
// rejecting non-canonical spellings prevents the proxy and upstream from
// reading different fields (e.g. "ARGUMENTS" satisfying policy while the
// upstream sees missing "arguments").
var (
	knownMessageKeys = map[string]string{
		"JSONRPC": "jsonrpc",
		"ID":      "id",
		"METHOD":  "method",
		"PARAMS":  "params",
		"RESULT":  "result",
		"ERROR":   "error",
	}
	knownParamsKeys = map[string]string{
		"NAME":      "name",
		"ARGUMENTS": "arguments",
	}
)

// checkObjectKeys rejects JSON containing an object, at any depth, with two
// keys that encoding/json would map to the same struct field, or a single
// non-canonical spelling of a known JSON-RPC / tools/call field name.
func checkObjectKeys(data []byte) error {
	type frameKind int
	const (
		frameOther frameKind = iota
		frameBatch
		frameMessage
		frameParams
	)
	type frame struct {
		kind      frameKind
		keys      map[string]struct{} // nil for arrays
		expectKey bool
		lastKey   string
	}
	var stack []*frame
	valueDone := func() {
		if n := len(stack); n > 0 && stack[n-1].keys != nil {
			stack[n-1].expectKey = true
		}
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	for {
		tok, err := dec.Token()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if n := len(stack); n > 0 && stack[n-1].keys != nil && stack[n-1].expectKey {
			top := stack[n-1]
			if tok == json.Delim('}') {
				stack = stack[:n-1]
				valueDone()
				continue
			}
			key, ok := tok.(string)
			if !ok {
				return fmt.Errorf("unexpected token %v", tok)
			}
			folded := foldKey(key)
			if _, dup := top.keys[folded]; dup {
				return fmt.Errorf("duplicate object key %q", key)
			}
			switch top.kind {
			case frameMessage:
				if want, known := knownMessageKeys[folded]; known && key != want {
					return fmt.Errorf("non-canonical object key %q", key)
				}
			case frameParams:
				if want, known := knownParamsKeys[folded]; known && key != want {
					return fmt.Errorf("non-canonical object key %q", key)
				}
			}
			top.keys[folded] = struct{}{}
			top.lastKey = key
			top.expectKey = false
			continue
		}
		switch tok {
		case json.Delim('{'):
			kind := frameOther
			if len(stack) == 0 {
				kind = frameMessage
			} else {
				parent := stack[len(stack)-1]
				if parent.kind == frameBatch {
					kind = frameMessage
				} else if parent.kind == frameMessage && parent.lastKey == "params" {
					kind = frameParams
				}
			}
			stack = append(stack, &frame{kind: kind, keys: map[string]struct{}{}, expectKey: true})
		case json.Delim('['):
			kind := frameOther
			if len(stack) == 0 {
				kind = frameBatch
			}
			stack = append(stack, &frame{kind: kind})
		case json.Delim(']'):
			stack = stack[:len(stack)-1]
			valueDone()
		default:
			valueDone()
		}
	}
}

// foldKey mirrors encoding/json's key folding so two keys fold equal exactly
// when encoding/json would match them to the same field.
func foldKey(s string) string {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); {
		if c := s[i]; c < utf8.RuneSelf {
			if 'a' <= c && c <= 'z' {
				c -= 'a' - 'A'
			}
			out = append(out, c)
			i++
			continue
		}
		r, n := utf8.DecodeRuneInString(s[i:])
		for {
			r2 := unicode.SimpleFold(r)
			if r2 <= r {
				r = r2
				break
			}
			r = r2
		}
		out = utf8.AppendRune(out, r)
		i += n
	}
	return string(out)
}

// errorResponseBody builds a JSON-RPC error response body for a single
// request id and error code/message. Notification ids (absent or null) are
// preserved as JSON null.
func errorResponseBody(id json.RawMessage, code int, message string) ([]byte, error) {
	resp := rpcMessage{
		JSONRPC: "2.0",
		ID:      id,
		Error: &rpcError{
			Code:    code,
			Message: message,
		},
	}
	if len(resp.ID) == 0 {
		resp.ID = json.RawMessage("null")
	}
	return json.Marshal(resp)
}

// batchErrorResponseBody builds a JSON-RPC batch error response with one error
// entry per supplied id. ids that are nil/empty are emitted as null.
func batchErrorResponseBody(ids []json.RawMessage, code int, message string) ([]byte, error) {
	resps := make([]rpcMessage, len(ids))
	for i, id := range ids {
		if len(id) == 0 {
			id = json.RawMessage("null")
		}
		resps[i] = rpcMessage{
			JSONRPC: "2.0",
			ID:      id,
			Error: &rpcError{
				Code:    code,
				Message: message,
			},
		}
	}
	return json.Marshal(resps)
}

// extractToolCallName pulls the tool name, decoded arguments, and the raw
// arguments JSON from a tools/call params payload. Returns ("", nil, nil,
// false) when the params do not carry a recognizable tool name (caller treats
// this as malformed). rawArgs may be non-nil even when args is nil (e.g. the
// arguments field is present but not a JSON object the policy can evaluate).
func extractToolCallName(params json.RawMessage) (string, any, json.RawMessage, bool) {
	if len(params) == 0 {
		return "", nil, nil, false
	}
	var p struct {
		Name      string          `json:"name"`
		Arguments json.RawMessage `json:"arguments"`
	}
	if err := json.Unmarshal(params, &p); err != nil {
		return "", nil, nil, false
	}
	if p.Name == "" {
		return "", nil, nil, false
	}
	if len(p.Arguments) == 0 {
		return p.Name, nil, nil, true
	}
	var args any
	dec := json.NewDecoder(bytes.NewReader(p.Arguments))
	dec.UseNumber()
	if err := dec.Decode(&args); err != nil {
		return p.Name, nil, p.Arguments, true
	}
	return p.Name, args, p.Arguments, true
}

// filterToolsListResult takes a tools/list result payload and returns a new
// payload with the tools array filtered to allowed names. Returns the
// re-encoded result and the number of removed entries. If the result does not
// contain a tools array, the input is returned unchanged with removed=0.
func filterToolsListResult(result json.RawMessage, allowed map[string]bool) (json.RawMessage, int, error) {
	if len(result) == 0 {
		return result, 0, nil
	}
	var decoded map[string]json.RawMessage
	if err := json.Unmarshal(result, &decoded); err != nil {
		return result, 0, nil
	}
	rawTools, ok := decoded["tools"]
	if !ok {
		return result, 0, nil
	}
	var tools []map[string]json.RawMessage
	if err := json.Unmarshal(rawTools, &tools); err != nil {
		return result, 0, nil
	}
	kept := make([]map[string]json.RawMessage, 0, len(tools))
	removed := 0
	for _, t := range tools {
		nameRaw, hasName := t["name"]
		if !hasName {
			kept = append(kept, t)
			continue
		}
		var name string
		if err := json.Unmarshal(nameRaw, &name); err != nil {
			kept = append(kept, t)
			continue
		}
		if allowed[name] {
			kept = append(kept, t)
		} else {
			removed++
		}
	}
	if removed == 0 {
		return result, 0, nil
	}
	newTools, err := json.Marshal(kept)
	if err != nil {
		return result, 0, err
	}
	decoded["tools"] = newTools
	out, err := json.Marshal(decoded)
	if err != nil {
		return result, 0, err
	}
	return out, removed, nil
}
