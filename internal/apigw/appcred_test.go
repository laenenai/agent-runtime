package apigw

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
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

func credTestCert(t *testing.T, name string) (tls.Certificate, string) {
	t.Helper()
	now := time.Now()
	return credTestCertValidity(t, name, now.Add(-time.Hour), now.Add(time.Hour))
}

func credTestCertValidity(t *testing.T, name string, notBefore, notAfter time.Time) (tls.Certificate, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create certificate: %v", err)
	}
	sum := sha256.Sum256(der)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, hex.EncodeToString(sum[:])
}

func credTestRegistry(t *testing.T, pin string) *appauth.Registry {
	t.Helper()
	path := filepath.Join(t.TempDir(), "issuers.yaml")
	doc := fmt.Sprintf("deployment_id: agent-runtime:test\nissuers:\n  - iss: https://app.example\n    name: app-example\n    jwks_url: https://app.example/.well-known/jwks.json\n    client_cert_sha256: %q\n    dev: true\n", pin)
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatalf("write issuers: %v", err)
	}
	reg, err := appauth.LoadIssuers(path, false)
	if err != nil {
		t.Fatalf("load issuers: %v", err)
	}
	return reg
}

func TestRequireIssuerCert(t *testing.T) {
	cert, pin := credTestCert(t, "app-a")
	_, otherPin := credTestCert(t, "app-b")
	reg := credTestRegistry(t, pin)
	ctx := context.Background()

	if err := requireIssuerCert(ctx, "https://app.example", reg); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("no cert: code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	ctxWithCert := context.WithValue(ctx, peerTLSKey{}, &tls.ConnectionState{PeerCertificates: []*x509.Certificate{mustParseCert(t, cert)}})
	if err := requireIssuerCert(ctxWithCert, "https://app.example", reg); err != nil {
		t.Fatalf("pinned cert: %v", err)
	}
	wrongReg := credTestRegistry(t, otherPin)
	if err := requireIssuerCert(ctxWithCert, "https://app.example", wrongReg); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("other pin: code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if err := requireIssuerCert(ctxWithCert, "https://unknown.example", reg); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("unknown issuer: code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
	if err := requireIssuerCert(ctxWithCert, "https://app.example", nil); connect.CodeOf(err) != connect.CodeUnauthenticated {
		t.Fatalf("nil registry: code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
	}
}

// TestRequireIssuerCertRejectsInvalidLeafValidity proves a certificate whose
// hash still matches the issuer pin cannot authenticate outside its validity
// period.
func TestRequireIssuerCertRejectsInvalidLeafValidity(t *testing.T) {
	now := time.Now()
	for _, tc := range []struct {
		name      string
		notBefore time.Time
		notAfter  time.Time
	}{
		{name: "expired", notBefore: now.Add(-2 * time.Hour), notAfter: now.Add(-time.Hour)},
		{name: "not yet valid", notBefore: now.Add(time.Hour), notAfter: now.Add(2 * time.Hour)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cert, pin := credTestCertValidity(t, "app-a", tc.notBefore, tc.notAfter)
			reg := credTestRegistry(t, pin)
			ctx := context.WithValue(context.Background(), peerTLSKey{}, &tls.ConnectionState{
				PeerCertificates: []*x509.Certificate{mustParseCert(t, cert)},
			})
			if err := requireIssuerCert(ctx, "https://app.example", reg); connect.CodeOf(err) != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", connect.CodeOf(err), err)
			}
		})
	}
}

func mustParseCert(t *testing.T, cert tls.Certificate) *x509.Certificate {
	t.Helper()
	parsed, err := x509.ParseCertificate(cert.Certificate[0])
	if err != nil {
		t.Fatalf("parse certificate: %v", err)
	}
	return parsed
}
