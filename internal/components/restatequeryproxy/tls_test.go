package restatequeryproxy_test

import (
	"context"
	"crypto/tls"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restateadmin/restateadmintest"
	"github.com/laenenai/agent-runtime/internal/telemetry"
)

// countingAdmin is a fake admin API that counts its calls.
func countingAdmin(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `{"rows":[]}`)
	}))
	t.Cleanup(admin.Close)
	return admin, &hits
}

// TestPrivateBindRequiresTLS (16e TLS): a bind on a private address without
// a certificate and key refuses the start, before it listens; so does half a
// pair.
func TestPrivateBindRequiresTLS(t *testing.T) {
	client := tokenFile(t, "client-token")
	certs := restateadmintest.WriteCerts(t, net.ParseIP("10.255.255.1"))
	for name, extra := range map[string][]string{
		"no TLS":    nil,
		"cert only": {"--restate-query-proxy-tls-cert-file", certs.CertFile},
		"key only":  {"--restate-query-proxy-tls-key-file", certs.KeyFile},
	} {
		args := append([]string{
			"--restate-query-proxy-addr", "10.255.255.1:19071", "--restate-admin-url", "http://127.0.0.1:1",
			"--restate-query-proxy-token-file", client,
		}, extra...)
		_, err := start(t, args...)
		if !errors.Is(err, restateadmin.ErrInvalidConfig) || strings.Contains(err.Error(), "listen tcp") {
			t.Errorf("%s: err = %v, want ErrInvalidConfig before listening", name, err)
		}
	}
}

// startTLS starts the proxy on addr with TLS and the client token; it
// returns the admin call counter.
func startTLS(t *testing.T, addr string, certs restateadmintest.Certs) *atomic.Int64 {
	t.Helper()
	admin, hits := countingAdmin(t)
	if _, err := start(t, "--restate-query-proxy-addr", addr, "--restate-admin-url", admin.URL,
		"--restate-query-proxy-token-file", tokenFile(t, "client-token"),
		"--restate-query-proxy-tls-cert-file", certs.CertFile,
		"--restate-query-proxy-tls-key-file", certs.KeyFile); err != nil {
		t.Fatalf("Start: %v", err)
	}
	return hits
}

func tlsExporter(t *testing.T, addr, caFile string) *restateadmin.Exporter {
	t.Helper()
	e, err := restateadmin.NewExporter(restateadmin.ExporterConfig{
		ProxyURL: "https://" + addr,
		CAFile:   caFile,
		Token:    "client-token",
		Logger:   slog.New(slog.NewTextHandler(io.Discard, nil)),
	})
	if err != nil {
		t.Fatalf("NewExporter: %v", err)
	}
	return e
}

// TestTLSProxyServesVerifiedExporter (16e TLS): with a certificate the proxy
// serves TLS (1.2 at least); an exporter that verifies it against the CA
// scrapes; an exporter with another CA fails with reason request and the
// admin API is not contacted; a client offering only TLS 1.1 is refused.
func TestTLSProxyServesVerifiedExporter(t *testing.T) {
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	certs := restateadmintest.WriteCerts(t, net.ParseIP("127.0.0.1"))
	addr := freeAddr(t)
	hits := startTLS(t, addr, certs)

	wrongCA := restateadmintest.WriteCerts(t, net.ParseIP("127.0.0.1")).CAFile
	if err := tlsExporter(t, addr, wrongCA).Scrape(context.Background()); err == nil {
		t.Fatal("an exporter with the wrong CA scraped")
	}
	if hits.Load() != 0 {
		t.Fatalf("admin calls after a wrong-CA scrape = %d, want 0", hits.Load())
	}
	failed := map[string]int64{}
	for _, p := range collect() {
		if p.Name == "agentruntime.restate.exporter.scrape_failures" {
			failed[p.Labels["reason"]] += p.Value
		}
	}
	if failed["request"] != 1 || len(failed) != 1 {
		t.Errorf("scrape_failures after a wrong CA = %v, want request: 1", failed)
	}

	e := tlsExporter(t, addr, certs.CAFile)
	if err := e.Scrape(context.Background()); err != nil {
		t.Fatalf("scrape with the right CA: %v", err)
	}
	if !e.Snapshot().Up || hits.Load() != 1 {
		t.Errorf("up=%v admin calls=%d, want up and 1", e.Snapshot().Up, hits.Load())
	}

	tooOld := &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} //nolint:gosec // deliberately too old: must be refused
	tooOld.InsecureSkipVerify = true                                                  //nolint:gosec // only the version is under test
	conn, err := (&tls.Dialer{Config: tooOld}).DialContext(context.Background(), "tcp", addr)
	if err == nil {
		_ = conn.Close()
		t.Error("a TLS 1.1 client completed a handshake")
	}
	// Plain HTTP to a TLS listener gets nothing useful.
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "http://"+addr+"/query", strings.NewReader(`{"query_id":"paused_invocations"}`))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Authorization", "Bearer client-token")
	if res, err := http.DefaultClient.Do(req); err == nil {
		_ = res.Body.Close()
		if res.StatusCode == http.StatusOK {
			t.Error("plain HTTP to the TLS listener was answered 200")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("admin calls = %d, want still 1", hits.Load())
	}
}

// TestTLSOnPrivateAddress (16e TLS): bound to one of this host's private
// addresses with a certificate, the proxy serves the verified exporter. It
// skips on a host with no private address.
func TestTLSOnPrivateAddress(t *testing.T) {
	ip := restateadmintest.PrivateIP()
	if ip == nil {
		t.Skip("no private address on this host")
	}
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", net.JoinHostPort(ip.String(), "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	certs := restateadmintest.WriteCerts(t, ip)
	hits := startTLS(t, addr, certs)
	if err := tlsExporter(t, addr, certs.CAFile).Scrape(context.Background()); err != nil {
		t.Fatalf("scrape over TLS on %s: %v", addr, err)
	}
	if hits.Load() != 1 {
		t.Errorf("admin calls = %d, want 1", hits.Load())
	}
}
