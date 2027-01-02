// Package bodycapture implements a transform that captures request bodies of
// matching requests and exposes them via PipelineResult.BodyCapture for the
// audit emitters to render as a `body_capture` group holding `request_body`
// and `request_body_truncated`.
//
// This transform captures request bodies only. It does not capture response
// bodies: BufferedBody buffers then replays rather than streaming, so reading
// a response body in a transform would stall SSE-streaming model replies
// (Anthropic / OpenAI) for the duration of the stream.
package bodycapture

import (
	"context"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"unicode/utf8"

	"gopkg.in/yaml.v3"

	"github.com/ironsh/iron-proxy/internal/hostmatch"
	"github.com/ironsh/iron-proxy/internal/transform"
)

func init() {
	transform.Register("body_capture", factory)
}

// defaultMaxRequestBodyBytes is the per-request cap when the config doesn't
// specify max_request_body_bytes. Sized for typical AI-prompt capture — a
// well-structured chat completion request is comfortably under 16 KB. Long
// conversation histories may truncate; the truncation flag in the audit
// surface lets downstream consumers see when this happens.
const defaultMaxRequestBodyBytes = 16 * 1024

// bodyCapture is the transform itself. Unexported because all external use
// goes through the factory registration.
type bodyCapture struct {
	rules               []hostmatch.Rule
	maxRequestBodyBytes int64
}

type config struct {
	MaxRequestBodyBytes int64                  `yaml:"max_request_body_bytes"`
	Rules               []hostmatch.RuleConfig `yaml:"rules"`
}

func factory(cfg yaml.Node, _ *slog.Logger) (transform.Transformer, error) {
	var c config
	if err := cfg.Decode(&c); err != nil {
		return nil, fmt.Errorf("parsing body_capture config: %w", err)
	}
	rules, err := hostmatch.CompileRules(c.Rules, "body_capture")
	if err != nil {
		return nil, err
	}
	maxBytes := c.MaxRequestBodyBytes
	if maxBytes <= 0 {
		maxBytes = defaultMaxRequestBodyBytes
	}
	return &bodyCapture{rules: rules, maxRequestBodyBytes: maxBytes}, nil
}

// Name returns the transform's registered name.
func (b *bodyCapture) Name() string { return "body_capture" }

// TransformRequest reads the request body via the pipeline's BufferedBody and,
// if the request matches a configured rule, attaches the captured (and
// possibly truncated) body bytes to TransformContext.BodyCapture. The proxy
// copies that onto PipelineResult after the pipeline returns; the audit
// emitters render it as a `body_capture` group with `request_body` +
// `request_body_truncated`. On a successful capture the transform also
// annotates its own trace entry with `captured_bytes` and `truncated` markers
// so the request_transforms array self-documents.
//
// Always returns ActionContinue — body_capture is observation-only and never
// rejects a request. Read errors are annotated for observability and swallowed
// so a misbehaving body reader can't take down the request.
func (b *bodyCapture) TransformRequest(_ context.Context, tctx *transform.TransformContext, req *http.Request) (*transform.TransformResult, error) {
	cont := &transform.TransformResult{Action: transform.ActionContinue}
	if !hostmatch.MatchAnyRule(b.rules, req) {
		return cont, nil
	}
	if req.Body == nil || req.Body == http.NoBody {
		return cont, nil
	}
	bb := transform.RequireBufferedBody(req.Body)
	// Read at most maxRequestBodyBytes+1 bytes: one extra byte is enough to
	// detect truncation without copying the entire body into memory.
	limit := b.maxRequestBodyBytes + 1
	var (
		data []byte
		err  error
	)
	if bufferedLen := bb.Len(); bufferedLen >= 0 {
		bufSize := int64(bufferedLen)
		if bufSize > limit {
			bufSize = limit
		}
		buf := make([]byte, bufSize)
		var n int
		n, err = io.ReadFull(bb, buf)
		if err == io.EOF || err == io.ErrUnexpectedEOF {
			err = nil
		}
		data = buf[:n]
	} else {
		data, err = io.ReadAll(io.LimitReader(bb, limit))
	}
	if err != nil {
		tctx.Annotate("body_capture_error", err.Error())
		return cont, nil
	}
	if len(data) == 0 {
		return cont, nil
	}
	truncated := bb.Truncated()
	if int64(len(data)) > b.maxRequestBodyBytes {
		data = data[:b.maxRequestBodyBytes]
		truncated = true
		// The byte-boundary cut above may have split a multi-byte UTF-8 rune,
		// leaving an invalid trailing fragment that renders as U+FFFD in the
		// audit JSON. Drop up to UTFMax-1 trailing bytes to land on a rune
		// boundary. Bounded so a body that is genuinely not UTF-8 (binary)
		// keeps its tail rather than being progressively stripped.
		for i := 0; i < utf8.UTFMax-1 && len(data) > 0; i++ {
			if r, size := utf8.DecodeLastRune(data); r != utf8.RuneError || size > 1 {
				break
			}
			data = data[:len(data)-1]
		}
	}
	tctx.BodyCapture = &capture{
		requestBody:          string(data),
		requestBodyTruncated: truncated,
	}
	// Lightweight markers on the transform's own trace entry so the
	// request_transforms array self-documents that a body was captured. The
	// body itself is not duplicated here — it lives in the top-level
	// body_capture group, which is cheaper for log consumers to query.
	tctx.Annotate("captured_bytes", len(data))
	tctx.Annotate("truncated", truncated)
	return cont, nil
}

// TransformResponse is a no-op for body_capture. See the package doc for why
// response bodies are not captured.
func (b *bodyCapture) TransformResponse(_ context.Context, _ *transform.TransformContext, _ *http.Request, _ *http.Response) (*transform.TransformResult, error) {
	return &transform.TransformResult{Action: transform.ActionContinue}, nil
}

// capture is the concrete implementation of transform.BodyCapture.
type capture struct {
	requestBody          string
	requestBodyTruncated bool
}

func (c *capture) RequestBody() string        { return c.requestBody }
func (c *capture) RequestBodyTruncated() bool { return c.requestBodyTruncated }
