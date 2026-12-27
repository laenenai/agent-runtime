package admin_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/admin"
	"github.com/laenenai/agent-runtime/apphost/apphosttest"
)

func newAdminTLSServer(t *testing.T, cfg admin.Config) *httptest.Server {
	t.Helper()
	certificatePEM, keyPEM, _ := apphosttest.NewCert(t, "127.0.0.1")
	directory := t.TempDir()
	certificateFile := filepath.Join(directory, "admin.crt")
	keyFile := filepath.Join(directory, "admin.key")
	if err := os.WriteFile(certificateFile, certificatePEM, 0o600); err != nil {
		t.Fatalf("write server certificate: %v", err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatalf("write server key: %v", err)
	}
	tlsConfig, err := admin.TLSConfig(certificateFile, keyFile)
	if err != nil {
		t.Fatalf("TLSConfig(): %v", err)
	}
	server := httptest.NewUnstartedServer(newTestHandler(t, cfg))
	server.TLS = tlsConfig
	server.StartTLS()
	t.Cleanup(server.Close)
	return server
}

func adminTLSClient(t *testing.T, server *httptest.Server, certificate *tls.Certificate, maxVersion uint16) *http.Client {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	clientTLS := &tls.Config{
		MinVersion: tls.VersionTLS12,
		MaxVersion: maxVersion,
		RootCAs:    roots,
	}
	if certificate != nil {
		clientTLS.Certificates = []tls.Certificate{*certificate}
	}
	transport := &http.Transport{TLSClientConfig: clientTLS}
	t.Cleanup(transport.CloseIdleConnections)
	return &http.Client{Transport: transport, Timeout: 10 * time.Second}
}

func postAdminTLS(t *testing.T, client *http.Client, url string) (string, int, error) {
	t.Helper()
	request, err := http.NewRequestWithContext(context.Background(), http.MethodPost, url, bytes.NewBufferString(`{}`))
	if err != nil {
		t.Fatalf("create TLS request: %v", err)
	}
	request.Header.Set("Content-Type", "application/json")
	response, err := client.Do(request)
	if err != nil {
		return "", 0, err
	}
	defer func() { _ = response.Body.Close() }()
	body, readErr := io.ReadAll(response.Body)
	if readErr != nil {
		t.Fatalf("read TLS response: %v", readErr)
	}
	return string(body), response.StatusCode, nil
}

func TestAdminRequiresClientCert(t *testing.T) {
	pinned, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	server := newAdminTLSServer(t, cfg)

	withoutCertificate := adminTLSClient(t, server, nil, tls.VersionTLS13)
	if _, _, err := postAdminTLS(t, withoutCertificate, server.URL+whoamiPath); err == nil {
		t.Fatal("TLS handshake without a client certificate succeeded")
	}

	unpinned, _ := apphosttest.NewClientCert(t)
	withUnpinned := adminTLSClient(t, server, &unpinned, tls.VersionTLS13)
	body, status, err := postAdminTLS(t, withUnpinned, server.URL+whoamiPath)
	if err != nil {
		t.Fatalf("request with unpinned certificate: %v", err)
	}
	if status != http.StatusUnauthorized || body != `{"code":"unauthenticated"}` {
		t.Errorf("unpinned response = %d %q, want 401 unauthenticated", status, body)
	}

	withPinned := adminTLSClient(t, server, &pinned, tls.VersionTLS13)
	_, status, err = postAdminTLS(t, withPinned, server.URL+whoamiPath)
	if err != nil || status != http.StatusOK {
		t.Errorf("request with pinned certificate = status %d, %v; want 200", status, err)
	}
}

func TestAdminTLS13Only(t *testing.T) {
	pinned, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(pin)
	server := newAdminTLSServer(t, cfg)
	client := adminTLSClient(t, server, &pinned, tls.VersionTLS12)
	if _, _, err := postAdminTLS(t, client, server.URL+whoamiPath); err == nil {
		t.Fatal("TLS 1.2 handshake succeeded, want TLS 1.3 only")
	}
}

func TestExpiredPinnedCertRefused(t *testing.T) {
	expired, pin := apphosttest.NewExpiredClientCert(t)
	cfg, _ := newTestConfig(pin)
	server := newAdminTLSServer(t, cfg)
	client := adminTLSClient(t, server, &expired, tls.VersionTLS13)
	body, status, err := postAdminTLS(t, client, server.URL+whoamiPath)
	if err != nil {
		t.Fatalf("request with expired pinned certificate: %v", err)
	}
	if status != http.StatusUnauthorized || body != `{"code":"unauthenticated"}` {
		t.Errorf("expired response = %d %q, want 401 unauthenticated", status, body)
	}
}

func TestNotYetValidPinnedCertRefused(t *testing.T) {
	early, pin := apphosttest.NewNotYetValidClientCert(t)
	cfg, _ := newTestConfig(pin)
	server := newAdminTLSServer(t, cfg)
	client := adminTLSClient(t, server, &early, tls.VersionTLS13)
	body, status, err := postAdminTLS(t, client, server.URL+whoamiPath)
	if err != nil {
		t.Fatalf("request with not-yet-valid pinned certificate: %v", err)
	}
	if status != http.StatusUnauthorized || body != `{"code":"unauthenticated"}` {
		t.Errorf("not-yet-valid response = %d %q, want 401 unauthenticated", status, body)
	}
}

func TestPinComparedOnLeafSHA256(t *testing.T) {
	pinned, pin := apphosttest.NewClientCert(t)
	other, otherPin := apphosttest.NewClientCert(t)
	if pin == otherPin {
		t.Fatal("two independently generated certificates have the same pin")
	}
	if pinned.Leaf.Subject.String() != other.Leaf.Subject.String() {
		t.Fatal("test certificates must have the same subject")
	}
	cfg, _ := newTestConfig(pin)
	server := newAdminTLSServer(t, cfg)
	client := adminTLSClient(t, server, &other, tls.VersionTLS13)
	body, status, err := postAdminTLS(t, client, server.URL+whoamiPath)
	if err != nil {
		t.Fatalf("request with another key: %v", err)
	}
	if status != http.StatusUnauthorized || body != `{"code":"unauthenticated"}` {
		t.Errorf("other-key response = %d %q, want 401 unauthenticated", status, body)
	}
}

func TestAuthenticateNormalizesPin(t *testing.T) {
	certificate, pin := apphosttest.NewClientCert(t)
	cfg, _ := newTestConfig(strings.ToUpper(strings.Join([]string{pin[:16], pin[16:32], pin[32:48], pin[48:]}, ":")))
	response := adminRequest(t, newTestHandler(t, cfg), certificate, http.MethodPost, whoamiPath, `{}`)
	if response.status != http.StatusOK {
		t.Errorf("normalized pin response = %d %q, want 200", response.status, response.body)
	}
}
