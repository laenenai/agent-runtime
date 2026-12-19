package client_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"net/http/httptest"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/sdk/go/client"
	threadsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1"
	threadsconnect "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/threads/v1/v1connect"
)

type createThreadService struct {
	threadsconnect.UnimplementedThreadServiceHandler
}

func (s *createThreadService) CreateThread(_ context.Context, req *connect.Request[threadsv1.CreateThreadRequest]) (*connect.Response[threadsv1.CreateThreadResponse], error) {
	return connect.NewResponse(&threadsv1.CreateThreadResponse{ThreadId: req.Msg.GetSettings(), SettingsVersion: 1}), nil
}

func makeCA(t *testing.T) (*x509.Certificate, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate CA key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "test-ca"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create CA: %v", err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse CA: %v", err)
	}
	return cert, key
}

func makeLeaf(t *testing.T, ca *x509.Certificate, caKey *ecdsa.PrivateKey, serial int64, isServer bool) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate leaf key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	if isServer {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}
		tmpl.IPAddresses = []net.IP{net.ParseIP("127.0.0.1")}
		tmpl.DNSNames = []string{"localhost"}
	} else {
		tmpl.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create leaf: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func TestClientWithClientCertificate(t *testing.T) {
	t.Parallel()

	ca, caKey := makeCA(t)
	serverCert := makeLeaf(t, ca, caKey, 2, true)
	clientCert := makeLeaf(t, ca, caKey, 3, false)
	pool := x509.NewCertPool()
	pool.AddCert(ca)

	svc := &createThreadService{}
	_, handler := threadsconnect.NewThreadServiceHandler(svc)
	srv := httptest.NewUnstartedServer(handler)
	srv.TLS = &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{serverCert},
		ClientAuth:   tls.RequireAndVerifyClientCert,
		ClientCAs:    pool,
	}
	srv.StartTLS()
	t.Cleanup(srv.Close)

	c, err := client.New(srv.URL,
		client.WithTLSConfig(&tls.Config{RootCAs: pool}),
		client.WithClientCertificate(clientCert),
	)
	if err != nil {
		t.Fatalf("client.New: %v", err)
	}
	res, err := c.CreateThread(context.Background(), "signed-settings")
	if err != nil {
		t.Fatalf("CreateThread over mTLS: %v", err)
	}
	if res.GetThreadId() != "signed-settings" || res.GetSettingsVersion() != 1 {
		t.Fatalf("CreateThread response = %v, want thread id signed-settings version 1", res)
	}

	// Without the client certificate the same server refuses the call.
	bare, err := client.New(srv.URL, client.WithTLSConfig(&tls.Config{RootCAs: pool}))
	if err != nil {
		t.Fatalf("client.New without cert: %v", err)
	}
	if _, err := bare.CreateThread(context.Background(), "signed-settings"); err == nil {
		t.Fatal("CreateThread without a client certificate succeeded, want TLS refusal")
	}
}
