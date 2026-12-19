package toolgw

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/laenenai/agent-runtime/internal/netguard"
	"github.com/laenenai/agent-runtime/internal/toolctx"
)

// HeaderAgentContext carries the runtime's tool context token (contract §12e).
const HeaderAgentContext = "Agent-Context"

// maxAgentContext is §12e's cap on the context token.
const maxAgentContext = 2 << 10

// metadataAddrs are cloud metadata services that NotLocal would otherwise let
// through (169.254.169.254 is link-local and already refused).
var metadataAddrs = []netip.Addr{
	netip.MustParseAddr("fd00:ec2::254"),
	netip.MustParseAddr("100.100.100.200"),
}

// upstreamPolicy is the address policy for upstream MCP servers: private
// networks are allowed (an internal company MCP), but loopback, link-local and
// metadata addresses are not, unless allowLocal (dev) is set.
func upstreamPolicy(allowLocal bool) func(netip.Addr) bool {
	if allowLocal {
		return func(netip.Addr) bool { return true }
	}
	return func(a netip.Addr) bool {
		a = a.Unmap()
		for _, m := range metadataAddrs {
			if a == m {
				return false
			}
		}
		return netguard.NotLocal(a)
	}
}

// newUpstreamTransport is one shared transport whose dialer checks every
// resolved address and dials the checked IP. No proxy: an environment proxy
// would make the connection from somewhere the dialer cannot check.
func newUpstreamTransport(allowLocal bool) *http.Transport {
	d := &netguard.Dialer{Allow: upstreamPolicy(allowLocal)}
	return &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		MaxIdleConns:          64,
		IdleConnTimeout:       60 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
	}
}

// checkEndpoint enforces the upstream URL rules: https, or plain http only for
// a provider marked dev, with no userinfo, query or fragment.
func checkEndpoint(endpoint string, allowHTTP bool) error {
	u, err := url.Parse(endpoint)
	if err != nil || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("toolgw: invalid upstream endpoint")
	}
	switch {
	case u.Scheme == "https":
		return nil
	case u.Scheme == "http" && allowHTTP:
		return nil
	default:
		return errors.New("toolgw: upstream endpoint must be https")
	}
}

// callHeaders is what one upstream session sends besides the MCP body.
type callHeaders struct {
	authorization string // full header value, or empty for none
	agentContext  string
	idempotency   string
}

// errResponseTooLarge is returned by the capped body once the cap is passed.
var errResponseTooLarge = errors.New("toolgw: upstream response exceeds the size limit")

// capState records whether a session's response cap was hit, so the caller can
// report it even though the SDK wraps the read error away.
type capState struct{ hit atomic.Bool }

// headerTransport sets exactly the headers toolgw decides on and caps every
// response body. Nothing from the incoming request is copied implicitly.
type headerTransport struct {
	base http.RoundTripper
	h    callHeaders
	cap  int64
	st   *capState
}

func (t *headerTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	req = req.Clone(req.Context())
	for name := range req.Header {
		if toolctx.IsContextHeader(name) {
			delete(req.Header, name)
		}
	}
	req.Header.Del("Authorization")
	req.Header.Del("Proxy-Authorization")
	for _, name := range []string{
		"Connection", "Keep-Alive", "Proxy-Connection",
		"TE", "Trailer", "Transfer-Encoding", "Upgrade",
	} {
		req.Header.Del(name)
	}
	req.Header.Del(HeaderAgentContext)
	req.Header.Del("Idempotency-Key")
	if t.h.authorization != "" {
		req.Header.Set("Authorization", t.h.authorization)
	}
	if t.h.agentContext != "" {
		req.Header.Set(HeaderAgentContext, t.h.agentContext)
	}
	if t.h.idempotency != "" {
		req.Header.Set("Idempotency-Key", t.h.idempotency)
	}
	res, err := t.base.RoundTrip(req)
	if err != nil {
		return nil, err
	}
	res.Body = &cappedBody{rc: res.Body, left: t.cap, st: t.st}
	return res, nil
}

type cappedBody struct {
	rc   io.ReadCloser
	left int64
	st   *capState
}

func (b *cappedBody) Read(p []byte) (int, error) {
	if b.left <= 0 {
		var one [1]byte
		n, err := b.rc.Read(one[:])
		if n > 0 {
			b.st.hit.Store(true)
			return 0, errResponseTooLarge
		}
		return 0, err
	}
	if int64(len(p)) > b.left {
		p = p[:b.left]
	}
	n, err := b.rc.Read(p)
	b.left -= int64(n)
	return n, err
}

func (b *cappedBody) Close() error { return b.rc.Close() }

// connect opens one stateless streamable-HTTP session to an upstream. The
// client never follows a redirect (a 3xx becomes a failed call) and never
// retries a failed SDK request.
func connect(ctx context.Context, base http.RoundTripper, endpoint string, h callHeaders, timeout time.Duration, capBytes int64) (*mcp.ClientSession, *capState, error) {
	st := &capState{}
	client := mcp.NewClient(&mcp.Implementation{Name: "toolgw", Version: "0.2.0"}, nil)
	sess, err := client.Connect(ctx, &mcp.StreamableClientTransport{
		Endpoint: endpoint,
		HTTPClient: &http.Client{
			Transport: &headerTransport{base: base, h: h, cap: capBytes, st: st},
			// The call's context carries the deadline; the client's own
			// timeout is a backstop one second later, so a slow upstream is
			// classified by the context as a timeout, never as a generic
			// upstream failure.
			Timeout: timeout + time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		DisableStandaloneSSE: true,
		MaxRetries:           -1,
	}, nil)
	if err != nil {
		return nil, st, err
	}
	return sess, st, nil
}

// listAll pages through tools/list.
func listAll(ctx context.Context, sess *mcp.ClientSession) ([]*mcp.Tool, error) {
	var out []*mcp.Tool
	params := &mcp.ListToolsParams{}
	for page := 0; page < 20; page++ {
		res, err := sess.ListTools(ctx, params)
		if err != nil {
			return nil, err
		}
		out = append(out, res.Tools...)
		if res.NextCursor == "" {
			return out, nil
		}
		params = &mcp.ListToolsParams{Cursor: res.NextCursor}
	}
	return out, fmt.Errorf("toolgw: tools/list exceeded 20 pages")
}

// classify maps a failed upstream call onto a bounded outcome code.
func classify(ctx context.Context, st *capState, err error) string {
	var netErr net.Error
	switch {
	case st != nil && st.hit.Load():
		return "too_large"
	case errors.Is(ctx.Err(), context.DeadlineExceeded),
		errors.Is(err, context.DeadlineExceeded),
		errors.As(err, &netErr) && netErr.Timeout():
		return "timeout"
	default:
		return "upstream_error"
	}
}

// upstreamMessage is the clean, detail-free message returned for a failed call.
func upstreamMessage(outcome string) string {
	switch outcome {
	case "too_large":
		return "tool response exceeded the size limit"
	case "timeout":
		return "tool call timed out"
	default:
		return "tool call failed upstream"
	}
}
