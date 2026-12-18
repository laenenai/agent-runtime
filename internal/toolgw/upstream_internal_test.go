package toolgw

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
	"time"
)

// TestUpstreamAddressPolicy pins the netguard policy for configured providers:
// loopback, link-local and cloud metadata addresses are refused, private
// networks are allowed, and the dev flag lifts the refusal.
func TestUpstreamAddressPolicy(t *testing.T) {
	t.Parallel()
	strict := upstreamPolicy(false)
	refused := []string{
		"127.0.0.1", "::1", "169.254.169.254", "fd00:ec2::254",
		"100.100.100.200", "fe80::1", "0.0.0.0", "::ffff:127.0.0.1",
	}
	for _, raw := range refused {
		if strict(netip.MustParseAddr(raw)) {
			t.Errorf("%s allowed without the dev flag", raw)
		}
	}
	allowed := []string{"10.1.2.3", "192.168.1.10", "172.16.0.1", "fd12::1", "8.8.8.8"}
	for _, raw := range allowed {
		if !strict(netip.MustParseAddr(raw)) {
			t.Errorf("%s refused without the dev flag", raw)
		}
	}
	dev := upstreamPolicy(true)
	for _, raw := range refused {
		if !dev(netip.MustParseAddr(raw)) {
			t.Errorf("%s refused with the dev flag", raw)
		}
	}
}

// TestUpstreamDialRefusesLocalAddresses exercises the dialer itself: every
// loopback, link-local and metadata address is refused before a connection is
// attempted, while the dev transport can dial loopback.
func TestUpstreamDialRefusesLocalAddresses(t *testing.T) {
	t.Parallel()
	tr := newUpstreamTransport(false)
	for _, addr := range []string{
		"127.0.0.1:1",
		"[::1]:1",
		"169.254.169.254:80",
		"[fe80::1]:80",
		"100.100.100.200:80",
		"[fd00:ec2::254]:80",
	} {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		conn, err := tr.DialContext(ctx, "tcp", addr)
		cancel()
		if err == nil {
			_ = conn.Close()
			t.Errorf("dialed %s without the dev flag", addr)
			continue
		}
		if !strings.Contains(err.Error(), "not allowed") {
			t.Errorf("dial %s: %v, want an address-policy refusal", addr, err)
		}
	}

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	dev := newUpstreamTransport(true)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	conn, err := dev.DialContext(ctx, "tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("dev dial of loopback: %v", err)
	}
	_ = conn.Close()
}

type captureRT struct{ req *http.Request }

func (c *captureRT) RoundTrip(req *http.Request) (*http.Response, error) {
	c.req = req
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{},
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

// TestHeaderTransportSanitizesHeaders proves the outbound transport strips
// context, Authorization, Proxy-Authorization and hop-by-hop headers and sets
// only the gateway-chosen allow-list.
func TestHeaderTransportSanitizesHeaders(t *testing.T) {
	t.Parallel()
	inbound := func() *http.Request {
		req := httptest.NewRequestWithContext(context.Background(), http.MethodPost, "https://upstream.example/mcp", strings.NewReader("{}"))
		req.Header.Set("X-AR-Tenant", "t1")
		req.Header.Set("X-AR-Run", "r1")
		req.Header.Set("X-AR-Extra", "smuggled")
		req.Header.Set("Authorization", "Bearer inbound")
		req.Header.Set("Proxy-Authorization", "Basic smuggled")
		req.Header.Set("Agent-Context", "inbound-ctx")
		req.Header.Set("Idempotency-Key", "inbound-idem")
		req.Header.Set("Connection", "keep-alive")
		req.Header.Set("Keep-Alive", "timeout=5")
		req.Header.Set("Proxy-Connection", "keep-alive")
		req.Header.Set("TE", "trailers")
		req.Header.Set("Trailer", "X-AR-Trailer")
		req.Header.Set("Upgrade", "websocket")
		return req
	}
	checkForbidden := func(t *testing.T, h http.Header) {
		t.Helper()
		for _, name := range []string{
			"X-AR-Tenant", "X-AR-Run", "X-AR-Extra",
			"Proxy-Authorization", "Connection", "Keep-Alive",
			"Proxy-Connection", "TE", "Trailer", "Upgrade",
		} {
			if v := h.Get(name); v != "" {
				t.Errorf("%s = %q, want absent", name, v)
			}
		}
	}

	t.Run("explicit headers", func(t *testing.T) {
		base := &captureRT{}
		tr := &headerTransport{
			base: base,
			h: callHeaders{
				authorization: "Bearer runtime-token",
				agentContext:  "ctx-ok",
				idempotency:   "idem-ok",
			},
			cap: 1 << 10,
			st:  &capState{},
		}
		res, err := tr.RoundTrip(inbound())
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if base.req == nil {
			t.Fatal("base transport not called")
		}
		got := base.req.Header
		if v := got.Get("Authorization"); v != "Bearer runtime-token" {
			t.Errorf("Authorization = %q", v)
		}
		if v := got.Get("Agent-Context"); v != "ctx-ok" {
			t.Errorf("Agent-Context = %q", v)
		}
		if v := got.Get("Idempotency-Key"); v != "idem-ok" {
			t.Errorf("Idempotency-Key = %q", v)
		}
		checkForbidden(t, got)
	})

	t.Run("no credentials", func(t *testing.T) {
		base := &captureRT{}
		tr := &headerTransport{base: base, cap: 1 << 10, st: &capState{}}
		res, err := tr.RoundTrip(inbound())
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if base.req == nil {
			t.Fatal("base transport not called")
		}
		got := base.req.Header
		for _, name := range []string{"Authorization", "Agent-Context", "Idempotency-Key"} {
			if v := got.Get(name); v != "" {
				t.Errorf("%s = %q, want absent", name, v)
			}
		}
		checkForbidden(t, got)
	})
}
