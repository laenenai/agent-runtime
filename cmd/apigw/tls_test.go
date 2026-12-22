package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	threadsv1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1/v1connect"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
)

func clearGatewayTLSEnv(t *testing.T) {
	t.Helper()
	t.Setenv("APIGW_TLS_CERT_FILE", "")
	t.Setenv("APIGW_TLS_KEY_FILE", "")
	t.Setenv("APIGW_CLIENT_CA_FILE", "")
}

// TestProductionWithoutTLSRefusesStart proves production cannot silently fall
// back to a listener whose requests can never carry an app certificate.
func TestProductionWithoutTLSRefusesStart(t *testing.T) {
	clearGatewayTLSEnv(t)
	if _, err := serverTLSConfigFromEnv(true); err == nil {
		t.Fatal("production without TLS settings: no error")
	}
}

// TestDevelopmentPlainHTTPStillWorks proves an unset TLS configuration keeps
// the development listener on plain HTTP.
func TestDevelopmentPlainHTTPStillWorks(t *testing.T) {
	clearGatewayTLSEnv(t)
	tlsConfig, err := serverTLSConfigFromEnv(false)
	if err != nil {
		t.Fatalf("development TLS config: %v", err)
	}
	if tlsConfig != nil {
		t.Fatal("development without TLS settings: got a TLS config")
	}
	handler := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	baseURL, _ := startGatewayTestServer(t, handler, tlsConfig)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL, nil)
	if err != nil {
		t.Fatalf("build plain HTTP request: %v", err)
	}
	resp, err := (&http.Client{Timeout: 10 * time.Second}).Do(req)
	if err != nil {
		t.Fatalf("plain HTTP request: %v", err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusNoContent {
		t.Fatalf("status = %d, want %d", resp.StatusCode, http.StatusNoContent)
	}
}

// TestGatewayTLSClientCertificatePin proves the configured TLS listener passes
// a CA-verified pinned certificate to the app pin check, while a caller without
// a certificate reaches that check and is refused.
func TestGatewayTLSClientCertificatePin(t *testing.T) {
	clearGatewayTLSEnv(t)
	pki := newGatewayTestPKI(t)
	t.Setenv("APIGW_TLS_CERT_FILE", pki.certFile)
	t.Setenv("APIGW_TLS_KEY_FILE", pki.keyFile)
	t.Setenv("APIGW_CLIENT_CA_FILE", pki.caFile)
	tlsConfig, err := serverTLSConfigFromEnv(true)
	if err != nil {
		t.Fatalf("TLS config: %v", err)
	}
	if tlsConfig.MinVersion != tls.VersionTLS12 {
		t.Errorf("TLS minimum = %x, want TLS 1.2", tlsConfig.MinVersion)
	}
	if tlsConfig.ClientAuth != tls.VerifyClientCertIfGiven {
		t.Errorf("client auth = %v, want VerifyClientCertIfGiven", tlsConfig.ClientAuth)
	}

	registryPath := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf(`deployment_id: agent-runtime:test
issuers:
  - iss: https://app.example
    name: app-example
    jwks_url: https://app.example/jwks.json
    client_cert_sha256: %q
`, pki.clientPin)
	if err := os.WriteFile(registryPath, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuer registry: %v", err)
	}
	registry, err := appauth.LoadIssuers(registryPath, true)
	if err != nil {
		t.Fatalf("load issuer registry: %v", err)
	}
	appHandler := apigw.New(apigw.Config{App: registry, DeploymentID: "agent-runtime:test"}, nil, nil)
	handler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/ready" {
			w.WriteHeader(http.StatusNoContent)
			return
		}
		appHandler.ServeHTTP(w, r)
	})
	baseURL, _ := startGatewayTestServer(t, handler, tlsConfig)
	readyCtx, readyCancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer readyCancel()
	readyReq, err := http.NewRequestWithContext(readyCtx, http.MethodGet, baseURL+"/ready", nil)
	if err != nil {
		t.Fatalf("build readiness request: %v", err)
	}
	readyResp, err := pki.httpClient(nil).Do(readyReq)
	if err != nil {
		t.Fatalf("HTTPS readiness request: %v", err)
	}
	_ = readyResp.Body.Close()
	if readyResp.StatusCode != http.StatusNoContent {
		t.Fatalf("readiness status = %d, want %d", readyResp.StatusCode, http.StatusNoContent)
	}

	for _, tc := range []struct {
		name     string
		cert     *tls.Certificate
		wantCode connect.Code
	}{
		// ListModels has no catalog behind it here. Unavailable therefore proves
		// the pinned certificate passed authentication; Unauthenticated does not.
		{name: "pinned certificate", cert: &pki.clientCert, wantCode: connect.CodeUnavailable},
		{name: "no certificate", wantCode: connect.CodeUnauthenticated},
	} {
		t.Run(tc.name, func(t *testing.T) {
			client := threadsv1connect.NewThreadServiceClient(pki.httpClient(tc.cert), baseURL)
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, err := client.ListModels(ctx, connect.NewRequest(&threadsv1.ListModelsRequest{}))
			if connect.CodeOf(err) != tc.wantCode {
				t.Fatalf("code = %v, want %v (err: %v)", connect.CodeOf(err), tc.wantCode, err)
			}
		})
	}
}

// TestHTTPServerBounds proves every request phase except the streaming response
// has a bound. WriteTimeout deliberately stays zero for WatchRun.
func TestHTTPServerBounds(t *testing.T) {
	srv := newHTTPServer("127.0.0.1:0", http.NotFoundHandler(), nil)
	if srv.ReadHeaderTimeout <= 0 {
		t.Error("ReadHeaderTimeout is unset")
	}
	if srv.ReadTimeout <= 0 {
		t.Error("ReadTimeout is unset")
	}
	if srv.IdleTimeout <= 0 {
		t.Error("IdleTimeout is unset")
	}
	if srv.MaxHeaderBytes <= 0 {
		t.Error("MaxHeaderBytes is unset")
	}
	if srv.WriteTimeout != 0 {
		t.Errorf("WriteTimeout = %v, must stay unset for WatchRun", srv.WriteTimeout)
	}
}

func startGatewayTestServer(t *testing.T, handler http.Handler, tlsConfig *tls.Config) (string, *http.Server) {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(context.Background(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := newHTTPServer(listener.Addr().String(), handler, tlsConfig)
	errCh := make(chan error, 1)
	go func() { errCh <- serve(srv, listener) }()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
		_ = srv.Close()
		select {
		case err := <-errCh:
			if err != nil && !errors.Is(err, http.ErrServerClosed) {
				t.Errorf("server exit: %v", err)
			}
		case <-time.After(5 * time.Second):
			t.Error("server did not exit")
		}
	})
	scheme := "http"
	if tlsConfig != nil {
		scheme = "https"
	}
	return scheme + "://" + listener.Addr().String(), srv
}

type gatewayTestPKI struct {
	certFile   string
	keyFile    string
	caFile     string
	clientCert tls.Certificate
	clientPin  string
	roots      *x509.CertPool
}

func newGatewayTestPKI(t *testing.T) *gatewayTestPKI {
	t.Helper()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "gateway test CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER := createGatewayTestCertificate(t, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "gateway test server"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	serverDER := createGatewayTestCertificate(t, serverTemplate, ca, &serverKey.PublicKey, caKey)
	serverKeyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}

	clientKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate client key: %v", err)
	}
	clientTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(3),
		Subject:      pkix.Name{CommonName: "gateway test client"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	clientDER := createGatewayTestCertificate(t, clientTemplate, ca, &clientKey.PublicKey, caKey)
	clientPin := sha256.Sum256(clientDER)

	dir := t.TempDir()
	certFile := filepath.Join(dir, "server.crt")
	keyFile := filepath.Join(dir, "server.key")
	caFile := filepath.Join(dir, "ca.crt")
	writeGatewayTestPEM(t, certFile, "CERTIFICATE", serverDER)
	writeGatewayTestPEM(t, keyFile, "PRIVATE KEY", serverKeyDER)
	writeGatewayTestPEM(t, caFile, "CERTIFICATE", caDER)
	return &gatewayTestPKI{
		certFile: certFile,
		keyFile:  keyFile,
		caFile:   caFile,
		clientCert: tls.Certificate{
			Certificate: [][]byte{clientDER},
			PrivateKey:  clientKey,
		},
		clientPin: hex.EncodeToString(clientPin[:]),
		roots:     roots,
	}
}

func createGatewayTestCertificate(t *testing.T, template, parent *x509.Certificate, publicKey, parentKey any) []byte {
	t.Helper()
	der, err := x509.CreateCertificate(rand.Reader, template, parent, publicKey, parentKey)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	return der
}

func writeGatewayTestPEM(t *testing.T, path, blockType string, der []byte) {
	t.Helper()
	if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: blockType, Bytes: der}), 0o600); err != nil {
		t.Fatalf("write test PEM: %v", err)
	}
}

func (p *gatewayTestPKI) httpClient(cert *tls.Certificate) *http.Client {
	tlsConfig := &tls.Config{RootCAs: p.roots, MinVersion: tls.VersionTLS12}
	if cert != nil {
		tlsConfig.Certificates = []tls.Certificate{*cert}
	}
	return &http.Client{
		Transport: &http.Transport{TLSClientConfig: tlsConfig},
		Timeout:   10 * time.Second,
	}
}

// TestPartialTLSConfigRefused proves every incomplete combination of the three
// TLS settings is refused in development and production alike, never treated
// as plain HTTP or as TLS without client-certificate verification.
func TestPartialTLSConfigRefused(t *testing.T) {
	cases := []struct{ name, cert, key, ca string }{
		{"cert only", "cert.pem", "", ""},
		{"key only", "", "key.pem", ""},
		{"ca only", "", "", "ca.pem"},
		{"cert and key, no ca", "cert.pem", "key.pem", ""},
		{"cert and ca, no key", "cert.pem", "", "ca.pem"},
		{"key and ca, no cert", "", "key.pem", "ca.pem"},
	}
	for _, production := range []bool{false, true} {
		for _, tc := range cases {
			t.Run(fmt.Sprintf("%s/production=%v", tc.name, production), func(t *testing.T) {
				t.Setenv("APIGW_TLS_CERT_FILE", tc.cert)
				t.Setenv("APIGW_TLS_KEY_FILE", tc.key)
				t.Setenv("APIGW_CLIENT_CA_FILE", tc.ca)
				cfg, err := serverTLSConfigFromEnv(production)
				if err == nil {
					t.Fatalf("partial TLS settings accepted (config nil=%v)", cfg == nil)
				}
			})
		}
	}
}
