package restatex_test

import (
	"context"
	"encoding/pem"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"github.com/laenenai/agent-runtime/internal/restateadmin/restateadmintest"
	"github.com/laenenai/agent-runtime/internal/restatex"
)

// writeCA writes srv's certificate as a PEM CA file.
func writeCA(t *testing.T, srv *httptest.Server) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "ca.pem")
	b := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// TestNewIngressClient (R3 Task 16h): an ingress caller reaches an https
// ingress guard only with RESTATE_INGRESS_CA_FILE and trusts only that CA;
// https without a CA, a CA with plain http, and an unreadable CA are refused;
// plain http without a CA keeps the default client.
func TestNewIngressClient(t *testing.T) {
	t.Parallel()
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, `{}`)
	}))
	t.Cleanup(srv.Close)
	// Another CA (httptest's TLS servers all share one certificate).
	otherCA := restateadmintest.WriteCerts(t, net.ParseIP("127.0.0.1")).CAFile

	hc, err := restatex.NewIngressClient(srv.URL, writeCA(t, srv))
	if err != nil {
		t.Fatalf("NewIngressClient: %v", err)
	}
	ing := &restatex.Ingress{BaseURL: srv.URL, HC: hc}
	if err := ing.Call(context.Background(), "ThreadGate", "", "Send", map[string]string{}, nil); err != nil {
		t.Fatalf("call with the right CA: %v", err)
	}
	wrong, err := restatex.NewIngressClient(srv.URL, otherCA)
	if err != nil {
		t.Fatal(err)
	}
	ing.HC = wrong
	if err := ing.Call(context.Background(), "ThreadGate", "", "Send", map[string]string{}, nil); err == nil {
		t.Fatal("a call with another CA succeeded")
	}
	for name, tc := range map[string][2]string{
		"https without CA":  {srv.URL, ""},
		"CA with http":      {"http://127.0.0.1:1", writeCA(t, srv)},
		"missing CA file":   {srv.URL, filepath.Join(t.TempDir(), "absent.pem")},
		"CA file not a PEM": {srv.URL, writeFile(t, "not a certificate")},
	} {
		if _, err := restatex.NewIngressClient(tc[0], tc[1]); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if hc, err := restatex.NewIngressClient("http://127.0.0.1:1", ""); err != nil || hc != nil {
		t.Errorf("plain http without a CA = %v, %v; want the default client (nil)", hc, err)
	}
}

func writeFile(t *testing.T, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "f")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}
