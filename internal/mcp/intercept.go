package mcp

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"

	"github.com/ironsh/iron-proxy/internal/transform"
)

const (
	mediaTypeJSON = "application/json"
	mediaTypeSSE  = "text/event-stream"

	// maxMCPResponseBytes caps the size of a buffered application/json MCP
	// response body so a malicious or runaway upstream cannot exhaust memory.
	maxMCPResponseBytes = 16 << 20 // 16 MiB
)

// mediaTypeIs reports whether ct names the given media type, ignoring case
// and any parameters (e.g. "; charset=utf-8"). RFC 7231 §3.1.1.1 requires
// case-insensitive comparison of type and subtype.
func mediaTypeIs(ct, want string) bool {
	if ct == "" {
		return false
	}
	mt, _, err := mime.ParseMediaType(ct)
	if err != nil {
		return false
	}
	return mt == want
}

// EvaluateRequest applies the policy to an MCP request that has already
// matched a configured server. When the request should be rejected, returns a
// non-nil http.Response that the proxy must write to the client (and skip the
// upstream call). When it returns (nil, nil), the request is allowed; the
// caller forwards to upstream and then invokes WrapResponseBody on the
// response. When err is non-nil, the proxy should treat it as a 502.
//
// The req.Body must be a *transform.BufferedBody. EvaluateRequest reads it
// and resets so subsequent transforms (and the upstream forward) re-read
// cleanly.
func (p *Policy) EvaluateRequest(server *Server, req *http.Request, trace *Trace) (*http.Response, error) {
	if p == nil || server == nil {
		return nil, nil
	}

	// Streamable HTTP sends JSON-RPC messages via POST. Inspect every POST
	// regardless of its declared media type so clients cannot bypass policy by
	// omitting or falsifying Content-Type. GET listeners and other shapes pass
	// through; their responses are still wrapped if they arrive over
	// text/event-stream so the listener stream is filtered.
	if req.Method != http.MethodPost {
		return nil, nil
	}

	bb, ok := req.Body.(*transform.BufferedBody)
	if !ok {
		return nil, fmt.Errorf("mcp: expected *transform.BufferedBody, got %T", req.Body)
	}
	body, err := io.ReadAll(bb)
	if err != nil {
		return nil, fmt.Errorf("mcp: reading request body: %w", err)
	}
	bb.Reset()

	return p.EvaluateRequestWithBody(server, req, body, bb.Truncated(), trace)
}

// EvaluateRequestWithBody applies the policy to an MCP request using a
// caller-supplied body snapshot instead of reading req.Body. The proxy uses
// this to inspect the pre-transform body so secrets injected into req.Body by
// earlier transforms are never echoed in denial responses or logged in audit
// traces.
func (p *Policy) EvaluateRequestWithBody(server *Server, req *http.Request, body []byte, truncated bool, trace *Trace) (*http.Response, error) {
	if p == nil || server == nil {
		return nil, nil
	}
	if req.Method != http.MethodPost {
		return nil, nil
	}

	if bb, ok := req.Body.(*transform.BufferedBody); ok && bb.Truncated() {
		truncated = true
	}

	// If the buffered body hit the cap (retaining unread bytes beyond
	// maxBytes) or the declared Content-Length exceeds what was read, we
	// cannot reliably inspect the full JSON-RPC payload.
	if truncated || (req.ContentLength > 0 && int64(len(body)) < req.ContentLength) {
		trace.Append(Message{
			Direction: DirectionRequest,
			Decision:  DecisionDeny,
			Reason:    ReasonOversizeBody,
		})
		return p.policyErrorResponse(req, nil, false)
	}

	msgs, isBatch, err := decodeJSONRPC(body)
	if err != nil {
		trace.Append(Message{
			Direction: DirectionRequest,
			Decision:  DecisionDeny,
			Reason:    ReasonMalformedJSONRPC,
		})
		return p.policyErrorResponse(req, nil, isBatch)
	}

	denyAny := false
	ids := make([]json.RawMessage, len(msgs))
	for i, m := range msgs {
		ids[i] = m.ID
		entry := Message{
			Direction: DirectionRequest,
			Method:    m.Method,
			Decision:  DecisionAllow,
		}
		switch m.Method {
		case MethodToolsCall:
			name, args, rawArgs, ok := extractToolCallName(m.Params)
			entry.Tool = name
			entry.Arguments, entry.RawArguments = encodeArguments(rawArgs)
			if !ok {
				entry.Decision = DecisionDeny
				entry.Reason = ReasonMalformedJSONRPC
				denyAny = true
			} else if allowed, reason := server.EvaluateTool(name, args); !allowed {
				entry.Decision = DecisionDeny
				entry.Reason = reason
				denyAny = true
			}
		case MethodToolsList:
			trace.recordToolsListID(m.ID)
		}
		trace.Append(entry)
	}

	if !denyAny {
		return nil, nil
	}
	return p.policyErrorResponse(req, ids, isBatch)
}

// policyErrorResponse builds the synthetic JSON-RPC error envelope returned
// to the agent on policy denial. Single (isBatch=false) returns one error
// object using ids[0] (or null when ids is empty); batch returns an array of
// error objects, one per id.
func (p *Policy) policyErrorResponse(req *http.Request, ids []json.RawMessage, isBatch bool) (*http.Response, error) {
	var body []byte
	var err error
	if isBatch {
		if len(ids) == 0 {
			ids = []json.RawMessage{nil}
		}
		body, err = batchErrorResponseBody(ids, p.errorCode, p.errorMessage)
	} else {
		var id json.RawMessage
		if len(ids) > 0 {
			id = ids[0]
		}
		body, err = errorResponseBody(id, p.errorCode, p.errorMessage)
	}
	if err != nil {
		return nil, fmt.Errorf("mcp: building policy error response: %w", err)
	}
	return jsonRPCResponse(req, body), nil
}

func jsonRPCResponse(req *http.Request, body []byte) *http.Response {
	hdr := http.Header{}
	hdr.Set("Content-Type", mediaTypeJSON)
	hdr.Set("Content-Length", strconv.Itoa(len(body)))
	return &http.Response{
		StatusCode:    http.StatusOK,
		Status:        "200 OK",
		Proto:         "HTTP/1.1",
		ProtoMajor:    1,
		ProtoMinor:    1,
		Header:        hdr,
		Body:          io.NopCloser(bytes.NewReader(body)),
		Request:       req,
		ContentLength: int64(len(body)),
	}
}

// WrapResponseBody installs the response-side filter for an MCP-matched
// response. The returned body replaces resp.Body before the proxy's
// streaming or buffered writeResponse path runs.
//
// Behavior depends on Content-Type:
//   - application/json: read and decode the full body, filter tools/list
//     results, re-marshal, return a NewBufferedBodyFromBytes wrapper.
//   - text/event-stream: return a streaming filter that scans events as they
//     arrive, decodes the data payload as JSON-RPC, filters tools/list result
//     payloads, and re-emits the event. Other event shapes pass through.
//   - anything else: return the original body unchanged.
//
// When body is a *transform.BufferedBody on the SSE path, the filter reads
// through to the underlying upstream reader rather than the BufferedBody
// itself; otherwise the BufferedBody's eager io.ReadAll on first Read would
// block forever on a long-lived MCP listener stream.
func (p *Policy) WrapResponseBody(server *Server, contentType string, body io.ReadCloser, trace *Trace) (io.ReadCloser, error) {
	if p == nil || server == nil {
		return body, nil
	}
	allowed := server.AllowedToolNames()

	if mediaTypeIs(contentType, mediaTypeSSE) {
		inner := unwrapBufferedBody(body)
		return transform.NewBufferedBody(newSSEFilter(inner, allowed, trace), 0), nil
	}
	if !mediaTypeIs(contentType, mediaTypeJSON) {
		return body, nil
	}

	raw, err := io.ReadAll(io.LimitReader(body, maxMCPResponseBytes+1))
	truncated := false
	if bb, ok := body.(*transform.BufferedBody); ok {
		truncated = bb.Truncated()
	}
	closeErr := body.Close()
	if err != nil {
		return nil, fmt.Errorf("mcp: reading response body: %w", err)
	}
	if closeErr != nil {
		return nil, fmt.Errorf("mcp: closing upstream response body: %w", closeErr)
	}
	if int64(len(raw)) > maxMCPResponseBytes {
		return nil, fmt.Errorf("mcp: response body exceeds limit of %d bytes", maxMCPResponseBytes)
	}
	if truncated {
		return nil, fmt.Errorf("mcp: response body truncated at buffer limit")
	}

	filtered, _, err := filterJSONResponseBody(raw, allowed, trace)
	if err != nil {
		if trace != nil {
			trace.Append(Message{
				Direction: DirectionResponse,
				Decision:  DecisionAllow,
				Reason:    ReasonMalformedJSONRPC,
			})
		}
		return transform.NewBufferedBodyFromBytes(raw), nil
	}
	return transform.NewBufferedBodyFromBytes(filtered), nil
}

// unwrapBufferedBody returns an io.ReadCloser that reads directly from the
// upstream reader when body is a *transform.BufferedBody. The returned
// closer routes through the BufferedBody so the upstream connection is
// freed when the filter is closed.
func unwrapBufferedBody(body io.ReadCloser) io.ReadCloser {
	bb, ok := body.(*transform.BufferedBody)
	if !ok {
		return body
	}
	return struct {
		io.Reader
		io.Closer
	}{Reader: bb.StreamingReader(), Closer: bb}
}

// filterJSONResponseBody filters tools/list responses inside a non-streaming
// JSON body. The body may be a single JSON-RPC response or a batch. Only
// responses whose id was previously recorded as a tools/list request are
// rewritten; other results are emitted unchanged so a tools/call result that
// happens to contain a tools array is left alone.
func filterJSONResponseBody(raw []byte, allowed map[string]bool, trace *Trace) ([]byte, bool, error) {
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(raw, utf8BOM))
	if len(trimmed) == 0 {
		return raw, false, nil
	}
	if trimmed[0] == '[' {
		var batch []rpcMessage
		if err := json.Unmarshal(trimmed, &batch); err != nil {
			return nil, false, err
		}
		changed := false
		for i := range batch {
			removed := 0
			if trace.isToolsListResponse(batch[i].ID) {
				_, removed = filterMessageInPlace(&batch[i], allowed)
			}
			appendResponseAudit(trace, batch[i], removed)
			if removed > 0 {
				changed = true
			}
		}
		if !changed {
			return raw, false, nil
		}
		out, err := json.Marshal(batch)
		return out, err == nil, err
	}
	var single rpcMessage
	if err := json.Unmarshal(trimmed, &single); err != nil {
		return nil, false, err
	}
	removed := 0
	if trace.isToolsListResponse(single.ID) {
		_, removed = filterMessageInPlace(&single, allowed)
	}
	appendResponseAudit(trace, single, removed)
	if removed == 0 {
		return raw, false, nil
	}
	out, err := json.Marshal(single)
	return out, err == nil, err
}

// filterMessageInPlace mutates msg.Result if its tools array contains entries
// not in allowed. Caller is responsible for ensuring this is a tools/list
// response (via trace.isToolsListResponse) before invoking — otherwise an
// unrelated result whose payload happens to carry a top-level tools array
// would be rewritten.
func filterMessageInPlace(msg *rpcMessage, allowed map[string]bool) (json.RawMessage, int) {
	if len(msg.Result) == 0 {
		return msg.Result, 0
	}
	newRes, removed, err := filterToolsListResult(msg.Result, allowed)
	if err != nil || removed == 0 {
		return msg.Result, 0
	}
	msg.Result = newRes
	return newRes, removed
}

// appendResponseAudit records a single response-side audit entry for a
// JSON-RPC message. We do not always know the method on a response (servers
// echo only the id), so method is left blank unless the message itself was a
// server-initiated request carrying a method.
func appendResponseAudit(trace *Trace, msg rpcMessage, filtered int) {
	if trace == nil {
		return
	}
	entry := Message{
		Direction: DirectionResponse,
		Method:    msg.Method,
		Decision:  DecisionAllow,
	}
	if filtered > 0 {
		entry.Method = MethodToolsList
		entry.Decision = DecisionFiltered
		entry.Filtered = filtered
	}
	trace.Append(entry)
}

// sseFilter streams SSE events from upstream, filters JSON-RPC payloads,
// and re-emits the events to the client. Reads are driven by the proxy's
// streamSSE flush loop; each Read consumes one upstream event and copies
// the rewritten (or pass-through) bytes into the caller's buffer.
type sseFilter struct {
	upstream    io.ReadCloser
	br          *bufio.Reader
	allowed     map[string]bool
	trace       *Trace
	pending     []byte
	bomStripped bool
	done        bool
}

func newSSEFilter(upstream io.ReadCloser, allowed map[string]bool, trace *Trace) io.ReadCloser {
	return &sseFilter{
		upstream: upstream,
		br:       bufio.NewReader(upstream),
		allowed:  allowed,
		trace:    trace,
	}
}

func (f *sseFilter) Read(p []byte) (int, error) {
	if !f.bomStripped {
		f.bomStripped = true
		stripLeadingBOM(f.br)
	}
	for len(f.pending) == 0 {
		if f.done {
			return 0, io.EOF
		}
		ev, err := readSSEEvent(f.br)
		if ev != nil {
			f.pending = append(f.pending, f.rewriteEvent(ev)...)
		}
		if err != nil {
			f.done = true
			if err != io.EOF {
				if len(f.pending) == 0 {
					return 0, err
				}
				// Yield buffered bytes first; the next Read returns EOF.
				break
			}
		}
	}
	n := copy(p, f.pending)
	f.pending = f.pending[n:]
	if len(f.pending) == 0 {
		f.pending = nil
	}
	return n, nil
}

// rewriteEvent returns the bytes to emit for ev — the rewritten event when a
// tools/list result was filtered, or ev.raw verbatim for everything else
// (heartbeats, comments, non-JSON payloads, unrelated JSON-RPC messages).
func (f *sseFilter) rewriteEvent(ev *sseEvent) []byte {
	payload := ev.dataPayload()
	if len(payload) == 0 {
		return ev.raw
	}
	trimmed := bytes.TrimSpace(bytes.TrimPrefix(payload, utf8BOM))
	if len(trimmed) == 0 || (trimmed[0] != '{' && trimmed[0] != '[') {
		return ev.raw
	}
	filtered, changed, err := filterJSONResponseBody(trimmed, f.allowed, f.trace)
	if err != nil {
		if f.trace != nil {
			f.trace.Append(Message{
				Direction: DirectionResponse,
				Decision:  DecisionAllow,
				Reason:    ReasonMalformedJSONRPC,
			})
		}
		return ev.raw
	}
	if !changed {
		return ev.raw
	}
	return ev.rewriteData(filtered)
}

func (f *sseFilter) Close() error {
	return f.upstream.Close()
}
