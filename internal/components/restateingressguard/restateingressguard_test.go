package restateingressguard_test

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/spf13/pflag"

	"github.com/laenenai/agent-runtime/internal/components/restateingressguard"
	"github.com/laenenai/agent-runtime/internal/restateadmin"
	"github.com/laenenai/agent-runtime/internal/restateadmin/restateadmintest"
	"github.com/laenenai/agent-runtime/internal/serve"
	"github.com/laenenai/agent-runtime/internal/settings"
)

func flags(t *testing.T, c *restateingressguard.Component, args ...string) *pflag.FlagSet {
	t.Helper()
	fs := pflag.NewFlagSet("serve", pflag.ContinueOnError)
	if err := settings.Bind(fs, c.Settings()); err != nil {
		t.Fatalf("Bind: %v", err)
	}
	if err := fs.Parse(args); err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return fs
}

func freeAddr(t *testing.T) string {
	t.Helper()
	ln, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	return addr
}

// start configures and starts the component; it returns the start error.
func start(t *testing.T, args ...string) (serve.Running, error) {
	t.Helper()
	c := restateingressguard.New()
	if err := c.Configure(flags(t, c, args...)); err != nil {
		return nil, err
	}
	r, err := c.Start(context.Background(), nil)
	if r != nil {
		t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_ = r.Stop(ctx)
		})
	}
	return r, err
}

// countingUpstream is a fake ingress that counts its calls.
func countingUpstream(t *testing.T) (*httptest.Server, *atomic.Int64) {
	t.Helper()
	var hits atomic.Int64
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(up.Close)
	return up, &hits
}

// TestGuardRefusesPublicOrUnspecifiedBind (R3 Task 16h): the guard refuses to
// start on an unspecified or public address, or a port outside 1-65535,
// before it listens.
func TestGuardRefusesPublicOrUnspecifiedBind(t *testing.T) {
	t.Setenv("RESTATE_INGRESS_GUARD_ADDR", "")
	for _, addr := range []string{"0.0.0.0:19072", ":19072", "[::]:19072", "8.8.8.8:19072", "169.254.1.1:19072", "example.com:19072", "127.0.0.1:0", "127.0.0.1:99999", "127.0.0.1:http"} {
		_, err := start(t, "--restate-ingress-guard-addr", addr, "--restate-ingress-guard-upstream", "http://127.0.0.1:1")
		if !errors.Is(err, restateadmin.ErrInvalidConfig) {
			t.Errorf("bind %q: err = %v, want ErrInvalidConfig", addr, err)
		}
	}
}

// TestGuardPrivateBindRequiresTLS (R3 Task 16h): a private bind without a
// certificate and key refuses the start before it listens; so does half a
// pair, on loopback too.
func TestGuardPrivateBindRequiresTLS(t *testing.T) {
	certs := restateadmintest.WriteCerts(t, net.ParseIP("10.255.255.1"))
	for name, args := range map[string][]string{
		"private, no TLS":    {"--restate-ingress-guard-addr", "10.255.255.1:19072"},
		"private, cert only": {"--restate-ingress-guard-addr", "10.255.255.1:19072", "--restate-ingress-guard-tls-cert-file", certs.CertFile},
		"private, key only":  {"--restate-ingress-guard-addr", "10.255.255.1:19072", "--restate-ingress-guard-tls-key-file", certs.KeyFile},
		"loopback, key only": {"--restate-ingress-guard-addr", freeAddr(t), "--restate-ingress-guard-tls-key-file", certs.KeyFile},
	} {
		_, err := start(t, append(args, "--restate-ingress-guard-upstream", "http://127.0.0.1:1")...)
		if !errors.Is(err, restateadmin.ErrInvalidConfig) || strings.Contains(err.Error(), "listen tcp") {
			t.Errorf("%s: err = %v, want ErrInvalidConfig before listening", name, err)
		}
	}
}

// TestGuardRequiresUpstream (R3 Task 16h): no upstream, or one with
// userinfo or a path, refuses the start; no error echoes a credential.
func TestGuardRequiresUpstream(t *testing.T) {
	t.Setenv("RESTATE_INGRESS_GUARD_UPSTREAM", "")
	for _, up := range []string{"", "http://op:hunter2@127.0.0.1:1", "http://127.0.0.1:1/restate", "ftp://127.0.0.1:1"} {
		_, err := start(t, "--restate-ingress-guard-addr", freeAddr(t), "--restate-ingress-guard-upstream", up)
		if err == nil {
			t.Errorf("upstream %q: the guard started", up)
			continue
		}
		if strings.Contains(err.Error(), "hunter2") {
			t.Errorf("upstream %q: error names the credential: %v", up, err)
		}
	}
}

// TestGuardComponentServes (R3 Task 16h): on loopback the component forwards
// a signed gate path from the registration and refuses an awakeable resolve
// without contacting the upstream; it is Standalone.
func TestGuardComponentServes(t *testing.T) {
	c := restateingressguard.New()
	if !c.Standalone() || c.Name() != "restate-ingress-guard" {
		t.Fatalf("name %q standalone %v", c.Name(), c.Standalone())
	}
	up, hits := countingUpstream(t)
	addr := freeAddr(t)
	r, err := start(t, "--restate-ingress-guard-addr", addr, "--restate-ingress-guard-upstream", up.URL)
	if err != nil {
		t.Fatalf("Start: %v", err)
	}
	if got := r.(interface{ Addr() string }).Addr(); got != addr {
		t.Fatalf("bound %s, want %s", got, addr)
	}
	post := func(client *http.Client, base, path string) int {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, base+path, strings.NewReader(`{}`))
		req.Header.Set("Content-Type", "application/json")
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST %s: %v", path, err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	if code := post(http.DefaultClient, "http://"+addr, "/restate/awakeables/sign_1AAAA/resolve"); code != http.StatusForbidden || hits.Load() != 0 {
		t.Errorf("awakeable resolve = %d with %d upstream calls, want 403 and none", code, hits.Load())
	}
	if code := post(http.DefaultClient, "http://"+addr, "/RunSignalsGate/Transition"); code != http.StatusOK || hits.Load() != 1 {
		t.Errorf("gate call = %d with %d upstream calls, want 200 and one", code, hits.Load())
	}
}

// TestGuardServesTLS (R3 Task 16h): with a certificate the guard serves TLS
// (1.2 at least); a client that trusts only the CA calls a gate, a client
// with another CA fails before anything reaches the upstream, and a TLS 1.1
// client is refused.
func TestGuardServesTLS(t *testing.T) {
	up, hits := countingUpstream(t)
	certs := restateadmintest.WriteCerts(t, net.ParseIP("127.0.0.1"))
	addr := freeAddr(t)
	if _, err := start(t, "--restate-ingress-guard-addr", addr, "--restate-ingress-guard-upstream", up.URL,
		"--restate-ingress-guard-tls-cert-file", certs.CertFile, "--restate-ingress-guard-tls-key-file", certs.KeyFile); err != nil {
		t.Fatalf("Start: %v", err)
	}
	client := func(caFile string) *http.Client {
		pem, err := os.ReadFile(caFile) //nolint:gosec // the test's own temp file
		if err != nil {
			t.Fatal(err)
		}
		pool := x509.NewCertPool()
		pool.AppendCertsFromPEM(pem)
		return &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	}
	call := func(c *http.Client) (int, error) {
		req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+addr+"/ThreadGate/Send", strings.NewReader(`{}`))
		res, err := c.Do(req)
		if err != nil {
			return 0, err
		}
		_ = res.Body.Close()
		return res.StatusCode, nil
	}
	wrong := restateadmintest.WriteCerts(t, net.ParseIP("127.0.0.1")).CAFile
	if _, err := call(client(wrong)); err == nil {
		t.Fatal("a client with another CA completed a call")
	}
	if hits.Load() != 0 {
		t.Fatalf("upstream calls after a wrong-CA client = %d", hits.Load())
	}
	if code, err := call(client(certs.CAFile)); err != nil || code != http.StatusOK || hits.Load() != 1 {
		t.Fatalf("gate call over TLS = %d, %v (%d upstream calls), want 200", code, err, hits.Load())
	}
	tooOld := &tls.Config{MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS11} //nolint:gosec // deliberately too old: must be refused
	tooOld.InsecureSkipVerify = true                                                  //nolint:gosec // only the version is under test
	if conn, err := (&tls.Dialer{Config: tooOld}).DialContext(context.Background(), "tcp", addr); err == nil {
		_ = conn.Close()
		t.Error("a TLS 1.1 client completed a handshake")
	}
}

// TestGuardTLSOnPrivateAddress (R3 Task 16h): bound to one of this host's
// private addresses with a certificate, the guard serves a verified client.
// It skips on a host with no private address.
func TestGuardTLSOnPrivateAddress(t *testing.T) {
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
	up, hits := countingUpstream(t)
	certs := restateadmintest.WriteCerts(t, ip)
	if _, err := start(t, "--restate-ingress-guard-addr", addr, "--restate-ingress-guard-upstream", up.URL,
		"--restate-ingress-guard-tls-cert-file", certs.CertFile, "--restate-ingress-guard-tls-key-file", certs.KeyFile); err != nil {
		t.Fatalf("Start: %v", err)
	}
	pem, err := os.ReadFile(certs.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(pem)
	c := &http.Client{Transport: &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}}}
	req, _ := http.NewRequestWithContext(context.Background(), http.MethodPost, "https://"+addr+"/ThreadGate/Send", strings.NewReader(`{}`))
	res, err := c.Do(req)
	if err != nil {
		t.Fatalf("TLS call on %s: %v", addr, err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || hits.Load() != 1 {
		t.Errorf("TLS call = %d (%d upstream calls), want 200", res.StatusCode, hits.Load())
	}
}
