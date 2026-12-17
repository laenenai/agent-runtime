package inputfetch

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestFetchAllowsPrivateAllowlistedHost is the on-prem case: with the default
// AllowPrivate=false, an allowlisted storage host on an RFC1918/ULA address is
// reachable over https. The server is bound to a real private interface address
// when the machine has one; otherwise the test skips.
func TestFetchAllowsPrivateAllowlistedHost(t *testing.T) {
	addr := privateInterfaceAddr(t)

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on private address %s: %v", addr, err)
	}
	body := []byte("private network storage body")
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	server.Listener = listener
	server.StartTLS()
	defer server.Close()

	// The default fetcher has the NotLocal policy and https-only validation.
	// httptest's certificate is ephemeral and names loopback/example.com, so
	// this test trusts it explicitly; the dialer under test is unchanged.
	f := New(Config{AllowedHosts: []string{addr.String()}})
	transport, ok := f.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", f.client.Transport)
	}
	cloned := transport.Clone()
	cloned.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // ephemeral httptest certificate.
	f.client.Transport = cloned

	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	store, err := natsx.WorkspaceBucket(ctx, js, tenancy.KeyFor("https://issuer.test", "t1"), testenv.Keys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}

	file := File{Name: "a.txt", URL: server.URL + "/a.txt"}
	stored, err := f.Fetch(ctx, store, tenancy.KeyFor("https://issuer.test", "t1"), "th1", "uploads/th1/", []File{file})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(stored) != 1 {
		t.Fatalf("stored = %d, want 1", len(stored))
	}

	rc, err := store.Get(ctx, tenancy.KeyFor("https://issuer.test", "t1"), "th1", stored[0].ObjectKey)
	if err != nil {
		t.Fatalf("get stored object: %v", err)
	}
	got, rerr := io.ReadAll(rc)
	cerr := rc.Close()
	if rerr != nil {
		t.Fatalf("read stored object: %v", rerr)
	}
	if cerr != nil {
		t.Fatalf("close stored object: %v", cerr)
	}
	if !bytes.Equal(got, body) {
		t.Fatalf("stored content is not byte-equal to the input")
	}
}

// privateInterfaceAddr returns a non-loopback private (RFC1918 or ULA) address
// this machine has, or skips the test.
func privateInterfaceAddr(t *testing.T) netip.Addr {
	t.Helper()
	addrs, err := net.InterfaceAddrs()
	if err != nil {
		t.Fatalf("interface addresses: %v", err)
	}
	for _, a := range addrs {
		var ip net.IP
		switch v := a.(type) {
		case *net.IPNet:
			ip = v.IP
		case *net.IPAddr:
			ip = v.IP
		default:
			continue
		}
		addr, ok := netip.AddrFromSlice(ip)
		if !ok {
			continue
		}
		addr = addr.Unmap()
		if addr.IsPrivate() && !addr.IsLoopback() {
			return addr
		}
	}
	t.Skip("no non-loopback private interface address")
	return netip.Addr{}
}
