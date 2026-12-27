package apphosttest

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"testing"
	"time"
)

// NewCert creates a fresh self-signed server certificate for host and returns
// its PEM pair and parsed TLS certificate.
func NewCert(t *testing.T, host string) (certPEM, keyPEM []byte, leaf tls.Certificate) {
	t.Helper()
	now := time.Now()
	certificate := newCertificate(t, host, x509.ExtKeyUsageServerAuth, now.Add(-time.Hour), now.Add(time.Hour))
	privateKey, ok := certificate.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		t.Fatal("test certificate private key has the wrong type")
	}
	keyDER, err := x509.MarshalECPrivateKey(privateKey)
	if err != nil {
		t.Fatalf("marshal test private key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certificate.Certificate[0]}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}), certificate
}

// NewClientCert creates a fresh client certificate and its lowercase SHA-256
// pin over the exact DER leaf bytes.
func NewClientCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	now := time.Now()
	return pinnedClientCertificate(t, now.Add(-time.Hour), now.Add(time.Hour))
}

// NewExpiredClientCert creates a client certificate whose validity ended an
// hour ago, together with its pin.
func NewExpiredClientCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	now := time.Now()
	return pinnedClientCertificate(t, now.Add(-3*time.Hour), now.Add(-time.Hour))
}

// NewNotYetValidClientCert returns a pinned client certificate whose validity
// starts in the future, and its pin.
func NewNotYetValidClientCert(t *testing.T) (tls.Certificate, string) {
	t.Helper()
	now := time.Now()
	return pinnedClientCertificate(t, now.Add(time.Hour), now.Add(3*time.Hour))
}

func pinnedClientCertificate(t *testing.T, notBefore, notAfter time.Time) (tls.Certificate, string) {
	t.Helper()
	certificate := newCertificate(t, "", x509.ExtKeyUsageClientAuth, notBefore, notAfter)
	pin := sha256.Sum256(certificate.Certificate[0])
	return certificate, hex.EncodeToString(pin[:])
}

func newCertificate(t *testing.T, host string, usage x509.ExtKeyUsage, notBefore, notAfter time.Time) tls.Certificate {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate test key: %v", err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "apphost-test"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{usage},
	}
	if host != "" {
		if ip := net.ParseIP(host); ip != nil {
			template.IPAddresses = []net.IP{ip}
		} else {
			template.DNSNames = []string{host}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &privateKey.PublicKey, privateKey)
	if err != nil {
		t.Fatalf("create test certificate: %v", err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatalf("parse test certificate: %v", err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: privateKey, Leaf: leaf}
}
