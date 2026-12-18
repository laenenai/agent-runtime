package toolgw_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// fakeSecretBao is an in-process OpenBao KV v2 server for auth tests. It serves
// only GET /v1/toolgw/data/<path> and checks the toolgw role's token.
type fakeSecretBao struct {
	mu       sync.Mutex
	token    string
	secrets  map[string]map[string]string
	versions map[string]int
	calls    int
	fail     bool
	status   int
	body     string
}

func newFakeSecretBao(t *testing.T, token string) (*fakeSecretBao, *httptest.Server) {
	t.Helper()
	f := &fakeSecretBao{
		token:    token,
		secrets:  map[string]map[string]string{},
		versions: map[string]int{},
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		if r.Header.Get("X-Vault-Token") != f.token {
			http.Error(w, `{"errors":["permission denied"]}`, http.StatusForbidden)
			return
		}
		if f.fail {
			status := f.status
			if status == 0 {
				status = http.StatusInternalServerError
			}
			http.Error(w, f.body, status)
			return
		}
		if r.Method != http.MethodGet {
			http.Error(w, `{"errors":["method not allowed"]}`, http.StatusMethodNotAllowed)
			return
		}
		const prefix = "/v1/toolgw/data/"
		if !strings.HasPrefix(r.URL.Path, prefix) {
			http.NotFound(w, r)
			return
		}
		path := strings.TrimPrefix(r.URL.Path, prefix)
		fields, ok := f.secrets[path]
		if !ok {
			http.Error(w, `{"errors":["secret not found"]}`, http.StatusNotFound)
			return
		}
		data := make(map[string]string, len(fields))
		for k, v := range fields {
			data[k] = v
		}
		version := f.versions[path]
		if version < 1 {
			version = 1
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     data,
				"metadata": map[string]any{"version": version},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeSecretBao) set(path, field, value string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.secrets[path] == nil {
		f.secrets[path] = map[string]string{}
	}
	f.secrets[path][field] = value
	f.versions[path]++
}

func (f *fakeSecretBao) setFail(fail bool, status int, body string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
	f.status = status
	f.body = body
}

func (f *fakeSecretBao) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// testClock is a manually advanced clock for cache and refresh tests.
type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func newTestClock(start time.Time) *testClock { return &testClock{now: start} }

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

// testPKI is a CA, a server certificate for 127.0.0.1 and a client
// certificate, all PEM-encoded for OpenBao secrets and a TLS test server.
type testPKI struct {
	caPEM         string
	serverCertPEM string
	serverKeyPEM  string
	clientCertPEM string
	clientKeyPEM  string
	clientCN      string
	serverTLS     *tls.Config
}

func newTestPKI(t *testing.T) testPKI {
	t.Helper()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "toolgw-test-ca"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	caPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}))
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM([]byte(caPEM)) {
		t.Fatal("append CA")
	}

	leaf := func(serial int64, cn string, server bool) (certPEM, keyPEM string, pair tls.Certificate) {
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl := &x509.Certificate{
			SerialNumber: big.NewInt(serial),
			Subject:      pkix.Name{CommonName: cn},
			NotBefore:    now.Add(-time.Hour),
			NotAfter:     now.Add(time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
		}
		if server {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
			tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
			tmpl.DNSNames = []string{"localhost"}
		} else {
			tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
		}
		der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, &key.PublicKey, caKey)
		if err != nil {
			t.Fatal(err)
		}
		keyDER, err := x509.MarshalECPrivateKey(key)
		if err != nil {
			t.Fatal(err)
		}
		certPEM = string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
		keyPEM = string(pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
		pair, err = tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
		if err != nil {
			t.Fatal(err)
		}
		return certPEM, keyPEM, pair
	}
	serverCert, serverKey, serverPair := leaf(2, "toolgw-test-server", true)
	clientCert, clientKey, _ := leaf(3, "toolgw-test-client", false)
	return testPKI{
		caPEM:         caPEM,
		serverCertPEM: serverCert,
		serverKeyPEM:  serverKey,
		clientCertPEM: clientCert,
		clientKeyPEM:  clientKey,
		clientCN:      "toolgw-test-client",
		serverTLS: &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: []tls.Certificate{serverPair},
			ClientAuth:   tls.RequireAndVerifyClientCert,
			ClientCAs:    caPool,
		},
	}
}

// tlsProvider is an MCP server requiring a verified client certificate that
// records the headers and peer certificate it saw.
type tlsProvider struct {
	srv     *httptest.Server
	mu      sync.Mutex
	count   int
	auth    []string
	peerCNs []string
}

func newTLSProvider(t *testing.T, cfg *tls.Config) *tlsProvider {
	t.Helper()
	server := mcp.NewServer(&mcp.Implementation{Name: "fake-tls", Version: "0"}, nil)
	server.AddTool(&mcp.Tool{
		Name:        "ok",
		Description: "provider tool ok",
		InputSchema: map[string]any{"type": "object"},
	}, func(_ context.Context, _ *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: "result of ok"}}}, nil
	})
	h := mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return server }, nil)
	p := &tlsProvider{}
	ts := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.mu.Lock()
		p.count++
		if v := r.Header.Get("Authorization"); v != "" {
			p.auth = append(p.auth, v)
		}
		if r.TLS != nil && len(r.TLS.PeerCertificates) > 0 {
			p.peerCNs = append(p.peerCNs, r.TLS.PeerCertificates[0].Subject.CommonName)
		}
		p.mu.Unlock()
		h.ServeHTTP(w, r)
	}))
	ts.TLS = cfg
	ts.StartTLS()
	t.Cleanup(ts.Close)
	p.srv = ts
	return p
}

func (p *tlsProvider) snapshot() (count int, auth, peerCNs []string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.count, append([]string(nil), p.auth...), append([]string(nil), p.peerCNs...)
}
