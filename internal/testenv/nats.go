// Package testenv provides test-only environments. It is imported only from
// _test.go files.
package testenv

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats-server/v2/server"
	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// NATS starts an in-process JetStream server private to t, with every runtime
// stream ensured at one replica. It needs no container, so it runs under
// -short.
func NATS(t *testing.T) (*nats.Conn, jetstream.JetStream) {
	t.Helper()
	srv := startServer(t, &server.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		JetStream: true,
		StoreDir:  t.TempDir(),
		NoLog:     true,
		NoSigs:    true,
	})

	nc, err := nats.Connect(srv.ClientURL())
	if err != nil {
		t.Fatalf("testenv: connect: %v", err)
	}
	t.Cleanup(nc.Close)
	js, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("testenv: jetstream: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("testenv: ensure streams: %v", err)
	}
	return nc, js
}

// NATSTLS starts an in-process TLS JetStream server and returns its URL and
// the path to the CA certificate that trusts it.
func NATSTLS(t *testing.T) (url, caFile string) {
	t.Helper()
	pki := writeTestPKI(t)
	srv := startServer(t, &server.Options{
		Host:      "127.0.0.1",
		Port:      -1,
		JetStream: true,
		StoreDir:  t.TempDir(),
		NoLog:     true,
		NoSigs:    true,
		TLSConfig: pki.tlsConfig,
	})
	return srv.ClientURL(), pki.caPath
}

// DevConfig is an in-process server started from the real dev nats.conf.
// Listen address, store directory and logging are the only settings changed;
// users, passwords, TLS and subject permissions come from the committed file.
type DevConfig struct {
	Server  *server.Server
	Options *server.Options
	CAFile  string
}

// NATSDevConfig starts an in-process server from deploy/dev/nats/nats.conf.
// It is not safe with t.Parallel: it sets the certificate and JS_KEY
// environment variables the config file reads.
func NATSDevConfig(t *testing.T) *DevConfig {
	t.Helper()
	return natsConfig(t, filepath.Join("deploy", "dev", "nats", "nats.conf"))
}

// NATSLabConfig starts an in-process server from the real sandboxd lab config.
// Like NATSDevConfig, it is not safe with t.Parallel.
func NATSLabConfig(t *testing.T) *DevConfig {
	t.Helper()
	return natsConfig(t, filepath.Join("deploy", "k8s", "sandboxd", "nats.conf"))
}

func natsConfig(t *testing.T, name string) *DevConfig {
	t.Helper()
	pki := writeTestPKI(t)
	t.Setenv("NATS_TLS_CERT", pki.certPath)
	t.Setenv("NATS_TLS_KEY", pki.keyPath)
	t.Setenv("JS_KEY", strings.Repeat("ab", 32))

	// A test's working directory is its own package, not this one, so locate
	// the repository from this source file.
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("testenv: cannot locate the source tree")
	}
	confPath := filepath.Join(filepath.Dir(source), "..", "..", name)
	raw, err := os.ReadFile(confPath) //nolint:gosec // fixed repository path
	if err != nil {
		t.Fatalf("testenv: read NATS config: %v", err)
	}
	for _, variable := range regexp.MustCompile(`\$NATS_[A-Z0-9_]+_PASSWORD`).FindAllString(string(raw), -1) {
		t.Setenv(strings.TrimPrefix(variable, "$"), "test-only-password")
	}
	opts, err := server.ProcessConfigFile(confPath)
	if err != nil {
		t.Fatalf("testenv: parse %s: %v", name, err)
	}
	opts.Host = "127.0.0.1"
	opts.Port = -1
	opts.NoLog = true
	opts.NoSigs = true
	opts.StoreDir = t.TempDir()
	srv := startServer(t, opts)
	return &DevConfig{Server: srv, Options: opts, CAFile: pki.caPath}
}

// Connect connects as one of the dev nats.conf users. The connection uses the
// same natsx.Connect path as every production process, including its
// per-identity inbox prefix.
func (d *DevConfig) Connect(t *testing.T, username string) *nats.Conn {
	t.Helper()
	password, ok := d.password(username)
	if !ok {
		t.Fatalf("testenv: user %q not present in dev nats.conf", username)
	}
	nc, err := natsx.Connect(natsx.Options{
		URL:      d.Server.ClientURL(),
		Name:     "test-" + username,
		CAFile:   d.CAFile,
		User:     username,
		Password: password,
	})
	if err != nil {
		t.Fatalf("testenv: connect as %s: %v", username, err)
	}
	t.Cleanup(nc.Close)
	return nc
}

// Core connects the runtime's CORE and KEYS identities and ensures the split
// streams and durable sandbox consumer. It returns the CORE NATS connection and
// the account-routing JetStream used by the production runtime.
func (d *DevConfig) Core(t *testing.T) (*nats.Conn, jetstream.JetStream) {
	t.Helper()
	nc := d.Connect(t, "runtime")
	coreJS, err := jetstream.New(nc)
	if err != nil {
		t.Fatalf("testenv: jetstream: %v", err)
	}
	keysJS, err := jetstream.New(d.Connect(t, "runtime-keys"))
	if err != nil {
		t.Fatalf("testenv: KEYS jetstream: %v", err)
	}
	js := natsx.RouteAccounts(coreJS, keysJS)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := natsx.EnsureStreams(ctx, js, 1); err != nil {
		t.Fatalf("testenv: ensure streams: %v", err)
	}
	return nc, js
}

// Route returns separate CORE and KEYS identities behind the production
// account-routing facade.
func (d *DevConfig) Route(t *testing.T, coreUser, keysUser string) jetstream.JetStream {
	t.Helper()
	core, err := jetstream.New(d.Connect(t, coreUser))
	if err != nil {
		t.Fatalf("testenv: CORE jetstream: %v", err)
	}
	keys, err := jetstream.New(d.Connect(t, keysUser))
	if err != nil {
		t.Fatalf("testenv: KEYS jetstream: %v", err)
	}
	return natsx.RouteAccounts(core, keys)
}

// Users lists every user the dev nats.conf defines, in every account.
func (d *DevConfig) Users() []string {
	out := make([]string, 0, len(d.Options.Users))
	for _, u := range d.Options.Users {
		out = append(out, u.Username)
	}
	return out
}

// User returns one configured identity, including its parsed permissions.
func (d *DevConfig) User(t *testing.T, username string) *server.User {
	t.Helper()
	for _, user := range d.Options.Users {
		if user.Username == username {
			return user
		}
	}
	t.Fatalf("testenv: user %q not present in NATS config", username)
	return nil
}

// SkillStoreUser is the dev identity of the shared skill store: the production
// runtime's user in the SKILLS account in deploy/dev/nats/nats.conf.
const SkillStoreUser = "runtime-skills"

// SkillStoreAdminUser is a dev/test-only identity used to simulate outside
// administration of the SKILLS account. It is never a production identity.
const SkillStoreAdminUser = "skills-test-admin"

// SkillStoreNATS starts the real dev nats.conf and returns a JetStream context
// in its SKILLS account, as the runtime's skill-store connection sees it. It
// is not safe with t.Parallel (see NATSDevConfig).
func SkillStoreNATS(t *testing.T) jetstream.JetStream {
	t.Helper()
	return skillStoreNATS(t, NATSDevConfig(t), SkillStoreUser)
}

// SkillStoreNATSWithAdmin starts the real dev nats.conf and returns separate
// JetStream contexts for the runtime and the dev/test-only SKILLS administrator.
// Both connections share one server, so the admin can simulate outside changes
// to the store the runtime is using. It is not safe with t.Parallel.
func SkillStoreNATSWithAdmin(t *testing.T) (jetstream.JetStream, jetstream.JetStream) {
	t.Helper()
	dev := NATSDevConfig(t)
	return skillStoreNATS(t, dev, SkillStoreUser), skillStoreNATS(t, dev, SkillStoreAdminUser)
}

func skillStoreNATS(t *testing.T, dev *DevConfig, username string) jetstream.JetStream {
	t.Helper()
	js, err := jetstream.New(dev.Connect(t, username))
	if err != nil {
		t.Fatalf("testenv: skill store jetstream: %v", err)
	}
	return js
}

func (d *DevConfig) password(username string) (string, bool) {
	for _, u := range d.Options.Users {
		if u.Username == username {
			return u.Password, true
		}
	}
	return "", false
}

func startServer(t *testing.T, opts *server.Options) *server.Server {
	t.Helper()
	srv, err := server.NewServer(opts)
	if err != nil {
		t.Fatalf("testenv: nats server: %v", err)
	}
	go srv.Start()
	if !srv.ReadyForConnections(10 * time.Second) {
		t.Fatal("testenv: nats server not ready")
	}
	t.Cleanup(srv.Shutdown)
	return srv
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
		t.Fatalf("testenv: generate CA key: %v", err)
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
		t.Fatalf("testenv: create CA certificate: %v", err)
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("testenv: parse CA certificate: %v", err)
	}

	serverKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("testenv: generate server key: %v", err)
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
		t.Fatalf("testenv: create server certificate: %v", err)
	}

	dir := t.TempDir()
	caPath := filepath.Join(dir, "ca.pem")
	writePEM(t, caPath, "CERTIFICATE", caDER, 0o644)
	keyPath := filepath.Join(dir, "server-key.pem")
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatalf("testenv: marshal server key: %v", err)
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
		t.Fatalf("testenv: create %s: %v", path, err)
	}
	if err := pem.Encode(f, &pem.Block{Type: blockType, Bytes: der}); err != nil {
		_ = f.Close()
		t.Fatalf("testenv: write %s: %v", path, err)
	}
	if err := f.Close(); err != nil {
		t.Fatalf("testenv: close %s: %v", path, err)
	}
}
