package netguard_test

import (
	"context"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/netguard"
)

func TestPublicOnly(t *testing.T) {
	t.Parallel()

	tests := []struct {
		addr string
		want bool
	}{
		// Review Focus 1: loopback, link-local metadata and IPv6 loopback.
		{"127.0.0.1", false},
		{"169.254.169.254", false},
		{"::1", false},
		{"8.8.8.8", true},
		{"::ffff:127.0.0.1", false},

		// RFC 1918 and IPv6 unique local addresses.
		{"10.0.0.1", false},
		{"172.16.5.4", false},
		{"192.168.1.10", false},
		{"fd00::1", false},

		// Link-local and multicast, IPv4 and IPv6.
		{"fe80::1", false},
		{"224.0.0.1", false},
		{"ff02::1", false},

		// Unspecified and the whole 0.0.0.0/8.
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"::", false},

		// Carrier-grade NAT.
		{"100.64.0.1", false},
		{"100.127.255.254", false},
		{"100.128.0.1", true},

		// A mapped public address stays allowed; a public IPv6 address too.
		{"::ffff:8.8.8.8", true},
		{"2606:4700:4700::1111", true},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			t.Parallel()
			if got := netguard.PublicOnly(netip.MustParseAddr(tt.addr)); got != tt.want {
				t.Errorf("PublicOnly(%s) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

// TestNotLocal is the on-prem storage policy: an allowlisted endpoint's private
// address is reachable, while the host's own loopback, the metadata service,
// the link and multicast addresses are not.
func TestNotLocal(t *testing.T) {
	t.Parallel()

	tests := []struct {
		addr string
		want bool
	}{
		// Private RFC1918 and IPv6 ULA: the on-prem deployment's storage.
		{"10.1.2.3", true},
		{"192.168.0.1", true},
		{"172.16.0.1", true},
		{"fd00::1", true},

		// Public addresses stay reachable too.
		{"8.8.8.8", true},
		{"2606:4700:4700::1111", true},
		{"::ffff:8.8.8.8", true},

		// Loopback, including its IPv4-mapped form.
		{"127.0.0.1", false},
		{"::1", false},
		{"::ffff:127.0.0.1", false},

		// Link-local, including the metadata address and fe80::/10.
		{"169.254.169.254", false},
		{"fe80::1", false},

		// Unspecified, 0.0.0.0/8 and multicast.
		{"0.0.0.0", false},
		{"0.1.2.3", false},
		{"::", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
	}
	for _, tt := range tests {
		t.Run(tt.addr, func(t *testing.T) {
			t.Parallel()
			if got := netguard.NotLocal(netip.MustParseAddr(tt.addr)); got != tt.want {
				t.Errorf("NotLocal(%s) = %v, want %v", tt.addr, got, tt.want)
			}
		})
	}
}

// mappingResolver is the custom resolver the plan calls for: it maps a name
// to an address without touching DNS, and counts how often it was asked.
type mappingResolver struct {
	addrs map[string][]netip.Addr
	calls atomic.Int32
}

func (r *mappingResolver) LookupNetIP(_ context.Context, _, host string) ([]netip.Addr, error) {
	r.calls.Add(1)
	addrs, ok := r.addrs[host]
	if !ok {
		return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
	}
	return addrs, nil
}

func TestDialerRefusesPrivateResolution(t *testing.T) {
	t.Parallel()

	resolver := &mappingResolver{addrs: map[string][]netip.Addr{
		"evil.test": {netip.MustParseAddr("127.0.0.1")},
	}}
	d := &netguard.Dialer{Allow: netguard.PublicOnly, Resolver: resolver}

	_, err := d.DialContext(context.Background(), "tcp", "evil.test:80")
	if err == nil {
		t.Fatal("DialContext to a name resolving to 127.0.0.1 succeeded, want refusal")
	}
	if !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("error = %v, want a netguard refusal", err)
	}
	if got := resolver.calls.Load(); got != 1 {
		t.Errorf("resolver called %d times, want exactly 1 (no second lookup)", got)
	}
}

func TestDialerConnectsToCheckedIP(t *testing.T) {
	t.Parallel()

	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		conn, err := ln.Accept()
		if err == nil {
			_ = conn.Close()
		}
	}()

	resolver := &mappingResolver{addrs: map[string][]netip.Addr{
		"public.test": {netip.MustParseAddr("127.0.0.1")},
	}}
	d := &netguard.Dialer{
		Allow:    func(netip.Addr) bool { return true },
		Resolver: resolver,
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("split listener address: %v", err)
	}

	conn, err := d.DialContext(context.Background(), "tcp", "public.test:"+port)
	if err != nil {
		t.Fatalf("DialContext: %v", err)
	}
	_ = conn.Close()
	if got := resolver.calls.Load(); got != 1 {
		t.Errorf("resolver called %d times, want exactly 1 (the checked IP is dialled directly)", got)
	}
}

func TestRedirectToPrivateRefused(t *testing.T) {
	t.Parallel()

	// The test server is on 127.0.0.1, which the Allow override admits only
	// for the first hop. The handler flips the flag before it sends the
	// redirect, so the hop to http://127.0.0.1:1/ is the one that gets
	// refused; if redirects bypassed the dialer the request would reach 1
	// instead and fail with ECONNREFUSED rather than a netguard refusal.
	var redirecting atomic.Bool
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		redirecting.Store(true)
		http.Redirect(w, r, "http://127.0.0.1:1/", http.StatusFound)
	}))
	defer srv.Close()

	loopback := netip.MustParseAddr("127.0.0.1")
	var allowedCalls, refusedCalls atomic.Int32
	d := &netguard.Dialer{Allow: func(a netip.Addr) bool {
		if a.Unmap() == loopback && !redirecting.Load() {
			allowedCalls.Add(1)
			return true
		}
		refusedCalls.Add(1)
		return false
	}}

	c := netguard.Client(5 * time.Second)
	tr, ok := c.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("Client transport is %T, want *http.Transport", c.Transport)
	}
	tr.DialContext = d.DialContext

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet, srv.URL, nil)
	if err != nil {
		t.Fatalf("new request: %v", err)
	}
	resp, err := c.Do(req)
	if resp != nil {
		_ = resp.Body.Close()
	}
	if err == nil {
		t.Fatal("request followed a redirect to 127.0.0.1:1, want refusal")
	}
	if !strings.Contains(err.Error(), "not allowed") {
		t.Errorf("error = %v, want a netguard refusal", err)
	}
	if allowedCalls.Load() == 0 {
		t.Error("first hop was never dialled through the netguard dialer")
	}
	if refusedCalls.Load() == 0 {
		t.Error("redirect hop was not re-checked through the netguard dialer")
	}
}
