package restateadmin

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net/netip"
	"os"
)

// minTLSVersion is the oldest TLS version the proxy and the exporter speak;
// Go negotiates TLS 1.3 when both sides offer it.
const minTLSVersion = tls.VersionTLS12

// IsLoopbackHost reports whether host (no port) is localhost or a loopback
// IP. Only there may the proxy and the exporter talk plain HTTP; a private
// address needs TLS.
func IsLoopbackHost(host string) bool {
	if host == "localhost" {
		return true
	}
	ip, err := netip.ParseAddr(host)
	return err == nil && ip.Unmap().IsLoopback()
}

// ServerTLSConfig loads the proxy's certificate and key. The error names
// neither file's content.
func ServerTLSConfig(certFile, keyFile string) (*tls.Config, error) {
	cert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("%w: cannot load the TLS certificate and key", ErrInvalidConfig)
	}
	return &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: minTLSVersion}, nil
}

// clientTLSConfig trusts only the CA certificates in caFile.
func clientTLSConfig(caFile string) (*tls.Config, error) {
	pem, err := os.ReadFile(caFile) //nolint:gosec // the operator's own setting
	if err != nil {
		return nil, fmt.Errorf("%w: cannot read the restate query proxy CA file", ErrInvalidConfig)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pem) {
		return nil, fmt.Errorf("%w: the restate query proxy CA file holds no certificate", ErrInvalidConfig)
	}
	return &tls.Config{RootCAs: pool, MinVersion: minTLSVersion}, nil
}
