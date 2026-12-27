package vhost

import (
	"crypto/tls"
	"errors"
)

// TLSConfig is the app listener's TLS configuration: TLS 1.3 only, HTTP/2
// with an HTTP/1.1 fallback, and one certificate per SNI, matched exactly
// against the app's host. An unknown server name fails the handshake, so a
// connection is never served under an app it did not name.
func (r *Router) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS13,
		NextProtos: []string{"h2", "http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host, ok := r.hosts[hello.ServerName]
			if !ok {
				return nil, errors.New("apphost/vhost: no app is hosted under this server name")
			}
			return host.certificate, nil
		},
	}
}
