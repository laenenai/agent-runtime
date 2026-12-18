package outputgrant

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// TestUploadAllowsPrivateAllowlistedHost is the on-prem case for exports: with
// the default AllowPrivate=false, an allowlisted storage host on an RFC1918/ULA
// address is reachable over https. The server is bound to a real private
// interface address when the machine has one; otherwise the test skips.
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
	server.StartTLS()
	defer server.Close()

	up := NewUploader(Config{
		RequireEncryption: false,
		AllowedHosts:      []string{addr.String()},
	})
	// httptest's certificate is ephemeral and names loopback/example.com, so
	// this test trusts it explicitly; the dialer under test is unchanged.
	transport, ok := up.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport = %T, want *http.Transport", up.client.Transport)
	}
	cloned := transport.Clone()
	cloned.TLSClientConfig = &tls.Config{InsecureSkipVerify: true} //nolint:gosec // ephemeral httptest certificate.
	up.client.Transport = cloned

	grant := Grant{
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

// TestOutputGrantDestinationPolicy (OGR-1) proves an output grant's destination
// is checked at intake and its dial through the same address policy as input
// links: an allowlisted host resolving to loopback, link-local, the metadata
// service or their mapped forms is refused before a connection, redirects are
// never followed, plain http needs AllowPrivate, userinfo is refused and
// max_bytes above 5 GiB is refused.
func TestOutputGrantDestinationPolicy(t *testing.T) {
	newGrant := func(rawURL string) Grant {
		return Grant{
			URL:      rawURL,
			Fields:   map[string]string{"key": "exports/${filename}"},
			MaxBytes: 1 << 20,
			Expires:  time.Now().Add(time.Minute),
		}
	}
	hostOf := func(t *testing.T, rawURL string) string {
		t.Helper()
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			t.Fatalf("parse %q: %v", rawURL, err)
		}
		return u.Host
	}

	t.Run("host not on allowlist", func(t *testing.T) {
		up := NewUploader(Config{
			RequireEncryption: false,
			AllowedHosts:      []string{"storage.example"},
		})
		_, err := up.Upload(context.Background(), "tenant1", newGrant("https://elsewhere.example/upload"), "r.txt", strings.NewReader("x"), 1)
		if !errors.Is(err, ErrHostNotAllowed) {
			t.Fatalf("err = %v, want ErrHostNotAllowed", err)
		}
	})

	t.Run("allowlisted name resolving to disallowed addresses", func(t *testing.T) {
		var hits atomic.Int32
		server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			hits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(server.Close)
		serverURL, err := url.Parse(server.URL)
		if err != nil {
			t.Fatalf("parse test server URL: %v", err)
		}
		_, port, err := net.SplitHostPort(serverURL.Host)
		if err != nil {
			t.Fatalf("split test server host: %v", err)
		}
		cases := []struct {
			name string
			url  string
			host string
		}{
			{"localhost name", "https://localhost:" + port + "/upload", "localhost:" + port},
			{"loopback", "https://127.0.0.1:" + port + "/upload", "127.0.0.1:" + port},
			{"metadata", "https://169.254.169.254/upload", "169.254.169.254"},
			{"mapped loopback", "https://[::ffff:127.0.0.1]/upload", "::ffff:127.0.0.1"},
			{"link local", "https://[fe80::1]/upload", "fe80::1"},
		}
		for _, tc := range cases {
			t.Run(tc.name, func(t *testing.T) {
				up := NewUploader(Config{
					RequireEncryption: false,
					AllowedHosts:      []string{tc.host},
				})
				// The allowlist check passes; the dialer must refuse the
				// checked address before any connection is made.
				_, err := up.Upload(context.Background(), "tenant1", newGrant(tc.url), "r.txt", strings.NewReader("x"), 1)
				if !errors.Is(err, ErrUploadFailed) {
					t.Fatalf("err = %v, want ErrUploadFailed from the address policy", err)
				}
				if strings.Contains(err.Error(), tc.host) {
					t.Errorf("error leaks the URL host: %v", err)
				}
			})
		}
		if got := hits.Load(); got != 0 {
			t.Fatalf("the disallowed-address server received %d requests, want 0", got)
		}
	})

	t.Run("redirect not followed", func(t *testing.T) {
		var targetHits atomic.Int32
		target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			targetHits.Add(1)
			w.WriteHeader(http.StatusOK)
		}))
		t.Cleanup(target.Close)
		redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			http.Redirect(w, r, target.URL+"/landing", http.StatusFound)
		}))
		t.Cleanup(redirector.Close)

		up := NewUploader(Config{
			RequireEncryption: false,
			AllowedHosts:      []string{hostOf(t, redirector.URL)},
			AllowPrivate:      true,
		})
		_, err := up.Upload(context.Background(), "tenant1", newGrant(redirector.URL+"/upload"), "r.txt", strings.NewReader("x"), 1)
		if !errors.Is(err, ErrUploadFailed) || !strings.Contains(err.Error(), "status 302") {
			t.Fatalf("err = %v, want ErrUploadFailed with status 302", err)
		}
		if got := targetHits.Load(); got != 0 {
			t.Fatalf("the redirect target received %d requests, want 0", got)
		}
	})

	t.Run("http without AllowPrivate", func(t *testing.T) {
		up := NewUploader(Config{
			RequireEncryption: false,
			AllowedHosts:      []string{"s3.example"},
		})
		err := up.Check(newGrant("http://s3.example/upload"), "tenant1")
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v, want ErrInvalid", err)
		}
	})

	t.Run("userinfo", func(t *testing.T) {
		up := NewUploader(Config{
			RequireEncryption: false,
			AllowedHosts:      []string{"s3.example"},
		})
		err := up.Check(newGrant("https://user:secret@s3.example/upload"), "tenant1")
		if !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v, want ErrInvalid", err)
		}
	})

	t.Run("max_bytes above 5 GiB", func(t *testing.T) {
		up := NewUploader(Config{
			RequireEncryption: false,
			AllowedHosts:      []string{"s3.example"},
		})
		over := newGrant("https://s3.example/upload")
		over.MaxBytes = 5368709121
		if err := up.Check(over, "tenant1"); !errors.Is(err, ErrInvalid) {
			t.Fatalf("err = %v, want ErrInvalid", err)
		}
		atCap := newGrant("https://s3.example/upload")
		atCap.MaxBytes = 5368709120
		if err := up.Check(atCap, "tenant1"); err != nil {
			t.Fatalf("max_bytes at 5 GiB: %v, want accepted", err)
		}
	})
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

// TestAllowPrivateWarnsMetadataBlock proves that enabling the development
// escape hatch logs a start-up warning that it also lifts the metadata-address
// block.
func TestAllowPrivateWarnsMetadataBlock(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	NewUploader(Config{RequireEncryption: false, AllowPrivate: true})
	text := logs.String()
	if !strings.Contains(text, "level=WARN") ||
		!strings.Contains(text, "OUTPUT_ALLOW_PRIVATE") ||
		!strings.Contains(text, "metadata") {
		t.Fatalf("log = %q, want a WARN naming OUTPUT_ALLOW_PRIVATE and the metadata-address block", text)
	}
}
