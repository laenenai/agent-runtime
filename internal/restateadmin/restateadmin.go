// Package restateadmin is the only code that reaches the Restate admin API at
// run time (R3 Task 16e), and it reaches only its POST /query, with SQL fixed
// in this file.
//
//   - Proxy (agent-runtime serve restate-query-proxy) holds the admin URL and
//     its credential. It forwards POST /query {"query_id": <id>} for an id in
//     the fixed allow-list below, as that id's SQL, and refuses everything
//     else with a 403, a fixed log line and a counter. It never contacts the
//     admin API for a refused request.
//   - Exporter (agent-runtime serve restate-exporter) knows only the proxy's
//     URL. It polls the paused-invocation query and exports
//     agentruntime.restate.invocations.paused{service, handler}, bounded to
//     the runtime's registered handler set, plus its own health
//     (agentruntime.restate.exporter.up and .scrape_age).
//
// The runtime itself never holds an admin setting (restatex.RefuseAdminSettings).
package restateadmin

import (
	"errors"
	"fmt"
	"net"
	"net/netip"
	"net/url"
	"os"
	"strconv"
	"strings"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// ErrInvalidConfig is returned for a configuration the proxy or exporter
// refuses to start with.
var ErrInvalidConfig = errors.New("restateadmin: invalid configuration")

// QueryPausedInvocations is the id of restatex.PausedInvocationsQuery.
const QueryPausedInvocations = "paused_invocations"

// allowedQueries is the proxy's whole allow-list: query id to fixed SQL. It
// is code, not configuration; a new query is a reviewed change here.
var allowedQueries = map[string]string{
	QueryPausedInvocations: restatex.PausedInvocationsQuery,
}

// QueryIDs returns the ids the proxy forwards.
func QueryIDs() []string {
	out := make([]string, 0, len(allowedQueries))
	for id := range allowedQueries {
		out = append(out, id)
	}
	return out
}

// ValidateListenAddr accepts only a host:port whose host is localhost, a
// loopback address or a private address (RFC 1918, IPv6 unique local), and
// whose port is a decimal number from 1 to 65535. An empty or unspecified
// host (":19071", "0.0.0.0", "::"), a public or link-local address, any other
// hostname, or a zero, named or out-of-range port is refused.
func ValidateListenAddr(addr string) error {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return fmt.Errorf("%w: listen address must be host:port", ErrInvalidConfig)
	}
	if !validPort(port) {
		return fmt.Errorf("%w: listen port must be a number from 1 to 65535", ErrInvalidConfig)
	}
	if host == "localhost" {
		return nil
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return fmt.Errorf("%w: listen host must be localhost or a loopback or private IP address", ErrInvalidConfig)
	}
	ip = ip.Unmap()
	if ip.IsUnspecified() {
		return fmt.Errorf("%w: listen address must not be unspecified (all interfaces)", ErrInvalidConfig)
	}
	if !ip.IsLoopback() && !ip.IsPrivate() {
		return fmt.Errorf("%w: listen address must be loopback or private", ErrInvalidConfig)
	}
	return nil
}

// validPort reports whether port is decimal digits only, from 1 to 65535.
func validPort(port string) bool {
	if port == "" || len(port) > 5 {
		return false
	}
	for _, c := range port {
		if c < '0' || c > '9' {
			return false
		}
	}
	n, err := strconv.Atoi(port)
	return err == nil && n >= 1 && n <= 65535
}

// baseURL parses an absolute http(s) base URL with no userinfo, no path
// beyond "/", no query and no fragment. Credentials belong in a token file,
// never in a URL. The error never echoes the URL.
func baseURL(name, raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" ||
		(u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || u.Opaque != "" || u.User != nil {
		return nil, fmt.Errorf("%w: %s must be an absolute http(s) URL with no userinfo, path, query or fragment", ErrInvalidConfig, name)
	}
	u.Path = ""
	return u, nil
}

// joinQuery returns base + "/query".
func joinQuery(base *url.URL) string {
	return strings.TrimSuffix(base.String(), "/") + "/query"
}

// ReadTokenFile reads a bearer token from path, trimmed of surrounding
// whitespace. A missing, unreadable or empty file is ErrInvalidConfig; the
// error names the setting, never the path's content. A token is read once at
// start: rotating it means restarting the process.
func ReadTokenFile(setting, path string) (string, error) {
	if path == "" {
		return "", fmt.Errorf("%w: %s is required", ErrInvalidConfig, setting)
	}
	raw, err := os.ReadFile(path) //nolint:gosec // the operator's own setting
	if err != nil {
		return "", fmt.Errorf("%w: cannot read %s", ErrInvalidConfig, setting)
	}
	token := strings.TrimSpace(string(raw))
	if token == "" {
		return "", fmt.Errorf("%w: %s is empty", ErrInvalidConfig, setting)
	}
	return token, nil
}
