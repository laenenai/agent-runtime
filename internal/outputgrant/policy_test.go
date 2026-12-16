package outputgrant_test

import (
	"bytes"
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/outputgrant"
)

// TestUploadAllowsPrivateAllowlistedHost is the on-prem case for exports: with
// the default AllowPrivate=false, an allowlisted storage host on an RFC1918/ULA
// address is reachable. The server is bound to a real private interface address
// when the machine has one; otherwise the test skips.
func TestUploadAllowsPrivateAllowlistedHost(t *testing.T) {
	addr := outputPrivateInterfaceAddr(t)

	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(addr.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on private address %s: %v", addr, err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
		w.WriteHeader(http.StatusOK)
	}))
	server.Listener = listener
	server.Start()
	defer server.Close()

	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: false,
		AllowedHosts:      []string{addr.String()},
	})
	grant := outputgrant.Grant{
		URL:      server.URL + "/upload",
		Fields:   map[string]string{"key": "exports/${filename}"},
		MaxBytes: 1 << 20,
		Expires:  time.Now().Add(time.Minute),
	}
	body := []byte("exported report")
	artifact, err := up.Upload(context.Background(), "tenant1", grant, "report.txt", bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if artifact.Key != "exports/report.txt" {
		t.Errorf("key = %q, want the expanded template", artifact.Key)
	}
}

// outputPrivateInterfaceAddr returns a non-loopback private (RFC1918 or ULA)
// address this machine has, or skips the test.
func outputPrivateInterfaceAddr(t *testing.T) netip.Addr {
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
