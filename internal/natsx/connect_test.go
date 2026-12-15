package natsx_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	natsserver "github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// TestConnectRequiresTLS pins the client contract: a TLS listener is not
// trusted without its CA, and is trusted with it. natsx.Connect turns RootCAs
// into a TLS connection rather than silently sending plaintext.
func TestConnectRequiresTLS(t *testing.T) {
	t.Parallel()

	pki := writeTestPKI(t)
	srv := startNATSServer(t, &natsserver.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		NoLog:     true,
		NoSigs:    true,
		TLSConfig: pki.tlsConfig,
	})

	if _, err := natsx.Connect(natsx.Options{URL: srv.ClientURL(), Name: "no-ca"}); err == nil {
		t.Fatal("Connect without the CA succeeded against a TLS server")
	}

	nc, err := natsx.Connect(natsx.Options{URL: srv.ClientURL(), Name: "with-ca", CAFile: pki.caPath})
	if err != nil {
		t.Fatalf("Connect with the CA: %v", err)
	}
	t.Cleanup(nc.Close)
	if !nc.IsConnected() {
		t.Fatal("connection is not connected after Connect")
	}
}

// TestRuntimeCannotWriteControls runs the real dev nats.conf: the runtime may
// watch the controls bucket (its kill-switch watcher), but only the API
// gateway may write it.
func TestRuntimeCannotWriteControls(t *testing.T) {
	srv, opts := startDevConfigServer(t)

	t.Run("watch controls is allowed", func(t *testing.T) {
		nc := connectAs(t, srv, opts, "runtime")
		sub, err := nc.SubscribeSync("$KV.controls.>")
		if err != nil {
			t.Fatalf("subscribe controls: %v", err)
		}
		defer func() { _ = sub.Unsubscribe() }()
		if _, err := sub.NextMsg(200 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
			t.Fatalf("subscribe controls: err = %v, want timeout (allowed, no messages)", err)
		}
	})

	t.Run("put controls is denied", func(t *testing.T) {
		nc := connectAs(t, srv, opts, "runtime")

		if err := nc.Publish("run.test.events", []byte("allowed")); err != nil {
			t.Fatalf("publish run event: %v", err)
		}
		if err := nc.FlushTimeout(2 * time.Second); err != nil {
			t.Fatalf("flush run event: %v", err)
		}
		if err := nc.LastError(); err != nil {
			t.Fatalf("runtime publish to a run subject was denied: %v", err)
		}

		if err := nc.Publish("$KV.controls.tool.fx_convert", []byte("stopped")); err != nil {
			t.Fatalf("publish controls: %v", err)
		}
		_ = nc.FlushTimeout(2 * time.Second)
		if !isPermissionViolation(nc.LastError()) {
			t.Fatalf("runtime put to controls: error = %v, want permission violation", nc.LastError())
		}
	})
}

// TestNodeUserCannotReadOtherNodes pins the per-node identity boundary: a node
// may address its own command, result and heartbeat subjects, and nothing
// belonging to another node.
func TestNodeUserCannotReadOtherNodes(t *testing.T) {
	srv, opts := startDevConfigServer(t)

	t.Run("subscribe another node", func(t *testing.T) {
		nc := connectAs(t, srv, opts, "node-a")

		own, err := nc.SubscribeSync("sandbox.node.a.s1.cmd")
		if err != nil {
			t.Fatalf("subscribe own command subject: %v", err)
		}
		defer func() { _ = own.Unsubscribe() }()
		if _, err := own.NextMsg(150 * time.Millisecond); !errors.Is(err, nats.ErrTimeout) {
			t.Fatalf("subscribe own command subject: err = %v, want timeout", err)
		}

		other, err := nc.SubscribeSync("sandbox.node.b.>")
		if err != nil {
			t.Fatalf("subscribe other node subject: %v", err)
		}
		defer func() { _ = other.Unsubscribe() }()
		if _, err := other.NextMsg(2 * time.Second); !isPermissionViolation(err) {
			t.Fatalf("node-a subscribed to sandbox.node.b.>: err = %v, want permission violation", err)
		}
	})

	t.Run("publish another node's results", func(t *testing.T) {
		nc := connectAs(t, srv, opts, "node-a")

		if err := nc.Publish("sandbox.results.a.s1", []byte("ok")); err != nil {
			t.Fatalf("publish own results: %v", err)
		}
		if err := nc.FlushTimeout(2 * time.Second); err != nil {
			t.Fatalf("flush own results: %v", err)
		}
		if err := nc.LastError(); err != nil {
			t.Fatalf("node-a publish to its own results was denied: %v", err)
		}

		if err := nc.Publish("sandbox.results.b.s1", []byte("forged")); err != nil {
			t.Fatalf("publish other results: %v", err)
		}
		_ = nc.FlushTimeout(2 * time.Second)
		if !isPermissionViolation(nc.LastError()) {
			t.Fatalf("node-a publish to sandbox.results.b.s1: error = %v, want permission violation", nc.LastError())
		}
	})
}

type testPKI struct {
	caPath    string
	certPath  string
	keyPath   string
	tlsConfig *tls.Config
}

// writeTestPKI writes a CA and a server certificate for 127.0.0.1 into a
// temporary directory and returns the CA path plus a server TLS config.
func writeTestPKI(t *testing.T) testPKI {
	t.Helper()

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "agent-runtime-test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serverTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2),
		Subject:      pkix.Name{CommonName: "nats"},
		DNSNames:     []string{"nats", "localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	serverDER, err := x509.CreateCertificate(rand.Reader, serverTemplate, caCert, &serverKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create server certificate: %v", err)
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	writePEM(t, caPath, "CERTIFICATE", caDER, 0o644)
	keyPath := filepath.Join(dir, "server-key.pem")
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	writePEM(t, keyPath, "PRIVATE KEY", keyDER, 0o600)
	certPath := filepath.Join(dir, "server.pem")
	writePEM(t, certPath, "CERTIFICATE", serverDER, 0o644)

	return testPKI{
		caPath:   caPath,
		certPath: certPath,
		keyPath:  keyPath,
		tlsConfig: &tls.Config{
			Certificates: []tls.Certificate{{Certificate: [][]byte{serverDER}, PrivateKey: serverKey}},
			MinVersion:   tls.VersionTLS12,
		},
	}
}

func writePEM(t *testing.T, path, blockType string, der []byte, mode os.FileMode) {
	t.Helper()
	//nolint:gosec // path is built from t.TempDir, not outside input
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, mode)
	if err != nil {
		t.Fatalf("create %s: %v", path, err)
	}
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		_ = f.Close()
		t.Fatalf("write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("close %s: %v", path, err)
	}
}

func startNATSServer(t *testing.T, opts *natsserver.Options) *natsserver.Server {
	t.Helper()
	srv, err := natsserver.NewServer(opts)
	if err != nil {
		t.Fatalf("new nats server: %v", err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("nats server not ready")
	}
	t.Cleanup(srv.Shutdown)
	return srv
}

// startDevConfigServer starts an in-process server from the real dev
// nats.conf. Only the parts that cannot be shared with a container are
// overridden: the listener address, the store directory and the log. Users,
// passwords and subject permissions come from the committed file.
func startDevConfigServer(t *testing.T) (*natsserver.Server, *natsserver.Options) {
	t.Helper()

	pki := writeTestPKI(t)
	t.Setenv("NATS_TLS_CERT", pki.certPath)
	t.Setenv("NATS_TLS_KEY", pki.keyPath)
	t.Setenv("NATS_TEST_CA", pki.caPath)
	t.Setenv("JS_KEY", strings.Repeat("ab", 32))

	opts, err := natsserver.ProcessConfigFile(filepath.Join("..", "..", "deploy", "dev", "nats", "nats.conf"))
	if err != nil {
		t.Fatalf("parse dev nats.conf: %v", err)
	}
	opts.Host = "127.0.0.1"
	opts.Port = -1
	opts.NoLog = true
	opts.NoSigs = true
	opts.StoreDir = t.TempDir()
	return startNATSServer(t, opts), opts
}

func connectAs(t *testing.T, srv *natsserver.Server, opts *natsserver.Options, username string) *nats.Conn {
	t.Helper()
	password, ok := passwordFor(opts, username)
	if !ok {
		t.Fatalf("user %q not present in dev nats.conf", username)
	}
	nc, err := natsx.Connect(natsx.Options{
		URL:      srv.ClientURL(),
		Name:     "test-" + username,
		CAFile:   os.Getenv("NATS_TEST_CA"),
		User:     username,
		Password: password,
	})
	if err != nil {
		t.Fatalf("connect as %s: %v", username, err)
	}
	t.Cleanup(nc.Close)
	return nc
}

func passwordFor(opts *natsserver.Options, username string) (string, bool) {
	for _, u := range opts.Users {
		if u.Username == username {
			return u.Password, true
		}
	}
	return "", false
}

func isPermissionViolation(err error) bool {
	return err != nil && (errors.Is(err, nats.ErrPermissionViolation) ||
		strings.Contains(strings.ToLower(err.Error()), "permissions violation"))
}
