package envd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// Client speaks the envd HTTP API over any stream the caller can dial: a
// unix socket in tests and local development, a vsock connection to a
// Firecracker VM in production. Every request gets a fresh connection (no
// keep-alive), because each vsock connection is its own transport.
type Client struct {
	hc   *http.Client
	base string
}

// NewClient returns a Client that opens a connection with dial for each
// request.
func NewClient(dial func(ctx context.Context) (net.Conn, error)) *Client {
	tr := &http.Transport{
		DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
			return dial(ctx)
		},
		DisableKeepAlives: true,
	}
	return &Client{hc: &http.Client{Transport: noTraceTransport{next: tr}}, base: "http://envd"}
}

// noTraceTransport strips every trace-context header before a request reaches
// envd. The sandbox is untrusted, so no traceparent, tracestate or baggage may
// cross into it even when a caller or an HTTP instrumentation adds them.
type noTraceTransport struct{ next http.RoundTripper }

func (t noTraceTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	r := req.Clone(req.Context())
	r.Header.Del("traceparent")
	r.Header.Del("tracestate")
	r.Header.Del("baggage")
	return t.next.RoundTrip(r)
}

// Exec runs req in the sandbox. Each output frame is passed to onFrame as it
// arrives; onFrame may be nil. The returned ExitInfo is the final frame's.
func (c *Client) Exec(ctx context.Context, req proto.ExecRequest, onFrame func(proto.OutputFrame)) (proto.ExitInfo, error) {
	var exit proto.ExitInfo

	body, err := json.Marshal(req)
	if err != nil {
		return exit, fmt.Errorf("exec: encode request: %w", err)
	}
	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/exec", bytes.NewReader(body))
	if err != nil {
		return exit, fmt.Errorf("exec: build request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := c.hc.Do(httpReq)
	if err != nil {
		return exit, fmt.Errorf("exec: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return exit, fmt.Errorf("exec: unexpected status %d", resp.StatusCode)
	}

	dec := json.NewDecoder(resp.Body)
	seenExit := false
	for {
		var f proto.OutputFrame
		err := dec.Decode(&f)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return exit, fmt.Errorf("exec: decode frame: %w", err)
		}
		if f.Exit != nil {
			exit = *f.Exit
			seenExit = true
		}
		if onFrame != nil {
			onFrame(f)
		}
	}
	if !seenExit {
		return exit, errors.New("exec: response ended without an exit status")
	}
	return exit, nil
}

// WriteFile streams r to path under the workspace root, creating parent
// directories. ErrPathEscape means the server refused the path.
func (c *Client) WriteFile(ctx context.Context, path string, r io.Reader) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/files/"+escapePath(path), r)
	if err != nil {
		return fmt.Errorf("write file: build request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := statusError(resp); err != nil {
		return fmt.Errorf("write file: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// ReadFile opens path under the workspace root. The caller must close the
// returned body. ErrPathEscape means the server refused the path.
func (c *Client) ReadFile(ctx context.Context, path string) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/files/"+escapePath(path), nil)
	if err != nil {
		return nil, fmt.Errorf("read file: build request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("read file: %w", err)
	}
	if err := statusError(resp); err != nil {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("read file: %w", err)
	}
	return resp.Body, nil
}

// List returns the entries below path, recursively, as paths relative to the
// workspace root.
func (c *Client) List(ctx context.Context, path string) ([]proto.FileInfo, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/list/"+escapePath(path), nil)
	if err != nil {
		return nil, fmt.Errorf("list: build request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := statusError(resp); err != nil {
		return nil, fmt.Errorf("list: %w", err)
	}
	var infos []proto.FileInfo
	if err := json.NewDecoder(resp.Body).Decode(&infos); err != nil {
		return nil, fmt.Errorf("list: decode response: %w", err)
	}
	return infos, nil
}

// Archive opens a gzip-compressed tar of the workspace. The caller must close
// the returned body. ErrPathEscape is not used here: an archive failure is an
// infrastructure fault.
func (c *Client) Archive(ctx context.Context) (io.ReadCloser, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.base+"/archive", nil)
	if err != nil {
		return nil, fmt.Errorf("archive: build request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("archive: %w", err)
	}
	if resp.StatusCode != http.StatusOK {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("archive: unexpected status %d", resp.StatusCode)
	}
	return resp.Body, nil
}

// Restore extracts a gzip-compressed workspace tar into the workspace root.
// ErrPathEscape means the server refused an entry that could leave the root.
func (c *Client) Restore(ctx context.Context, r io.Reader) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, c.base+"/archive", r)
	if err != nil {
		return fmt.Errorf("restore: build request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := statusError(resp); err != nil {
		return fmt.Errorf("restore: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

// Interrupt kills running bash calls and restarts the Python kernel. Files are
// kept; Python state is not.
func (c *Client) Interrupt(ctx context.Context) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+"/interrupt", nil)
	if err != nil {
		return fmt.Errorf("interrupt: build request: %w", err)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return fmt.Errorf("interrupt: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	if err := statusError(resp); err != nil {
		return fmt.Errorf("interrupt: %w", err)
	}
	_, _ = io.Copy(io.Discard, resp.Body)
	return nil
}

func statusError(resp *http.Response) error {
	switch resp.StatusCode {
	case http.StatusOK, http.StatusNoContent:
		return nil
	case http.StatusBadRequest:
		return ErrPathEscape
	default:
		return fmt.Errorf("envd: unexpected status %d", resp.StatusCode)
	}
}

// escapePath percent-encodes each segment but keeps the separators, so an
// absolute or climbing path reaches the server intact and is rejected there
// rather than being normalised by the URL parser.
func escapePath(p string) string {
	parts := strings.Split(p, "/")
	for i, part := range parts {
		parts[i] = url.PathEscape(part)
	}
	return strings.Join(parts, "/")
}
