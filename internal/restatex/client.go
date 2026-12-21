package restatex

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
)

// IngressCAFileEnv names the CA certificate file an ingress caller (apigw,
// the bridge, the runtime) verifies an https ingress guard against (R3 Task
// 16h). The guard serves TLS on a private address.
const IngressCAFileEnv = "RESTATE_INGRESS_CA_FILE"

// NewIngressClient returns the HTTP client for an ingress at baseURL. With
// caFile, the ingress must be https and the client trusts only that CA (TLS
// 1.2 at least); it ignores HTTP(S)_PROXY and never follows a redirect. An
// https ingress without caFile is refused, as is caFile with plain http.
// Plain http without caFile returns nil: the package's default client.
func NewIngressClient(baseURL, caFile string) (*http.Client, error) {
	u, err := url.Parse(baseURL)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, errors.New("restatex: the ingress URL must be an absolute http(s) URL")
	}
	if caFile == "" {
		if u.Scheme == "https" {
			return nil, fmt.Errorf("restatex: an https ingress needs %s", IngressCAFileEnv)
		}
		return nil, nil
	}
	if u.Scheme != "https" {
		return nil, fmt.Errorf("restatex: %s is set but the ingress URL is not https", IngressCAFileEnv)
	}
	pemBytes, err := os.ReadFile(caFile) //nolint:gosec // the operator's own setting
	if err != nil {
		return nil, fmt.Errorf("restatex: cannot read %s", IngressCAFileEnv)
	}
	pool := x509.NewCertPool()
	if !pool.AppendCertsFromPEM(pemBytes) {
		return nil, fmt.Errorf("restatex: %s holds no certificate", IngressCAFileEnv)
	}
	var tr *http.Transport
	if base, ok := http.DefaultTransport.(*http.Transport); ok {
		tr = base.Clone()
	} else {
		tr = &http.Transport{}
	}
	tr.Proxy = nil
	tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	return &http.Client{
		Transport:     otelhttp.NewTransport(tr),
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}
