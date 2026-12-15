// Package netguard is the SSRF boundary for tools that fetch arbitrary URLs.
//
// A URL handed to fetch_url comes from a model, so it must not be trusted to
// name a host the runtime can reach. The dialer resolves the name once, checks
// every address it got back, and then connects to one of those checked
// addresses itself. Handing the name to net.Dial instead would let a second
// lookup return a different address (DNS rebinding), which is why the checked
// IP is dialled directly.
//
// PublicOnly is the default policy. It rejects loopback, private, link-local,
// carrier-grade NAT, multicast, unspecified and 0.0.0.0/8 addresses, including
// their IPv4-mapped IPv6 forms.
package netguard

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/netip"
	"time"
)

// maxRedirects is the most redirects Client follows. Every hop is a new
// request and therefore goes through the dialer again.
const maxRedirects = 5

// Resolver is the small part of net.Resolver the dialer needs. Tests use it to
// map a name to a chosen address without touching DNS.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
}

// Dialer resolves, checks and connects to an address without a second lookup.
// A nil Allow means PublicOnly; a nil Resolver means net.DefaultResolver.
type Dialer struct {
	Allow    func(netip.Addr) bool
	Resolver Resolver
}

// DialContext implements the function http.Transport expects. It refuses the
// whole answer if any resolved address is not allowed, rather than picking an
// allowed one: a mixed answer is the signature of a host that is trying to
// reach something it should not.
func (d *Dialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil {
		return nil, fmt.Errorf("netguard: split %q: %w", address, err)
	}

	allow := d.Allow
	if allow == nil {
		allow = PublicOnly
	}

	var addrs []netip.Addr
	if ip, err := netip.ParseAddr(host); err == nil {
		addrs = []netip.Addr{ip}
	} else {
		resolver := d.Resolver
		if resolver == nil {
			resolver = net.DefaultResolver
		}
		addrs, err = resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			return nil, fmt.Errorf("netguard: resolve %q: %w", host, err)
		}
	}
	if len(addrs) == 0 {
		return nil, fmt.Errorf("netguard: resolve %q: no addresses", host)
	}

	for _, ip := range addrs {
		if !allow(ip) {
			return nil, fmt.Errorf("netguard: refusing %q: address %s is not allowed", host, ip)
		}
	}

	// Dial the checked IPs, never the name. The loop covers a host with
	// several public addresses where the first is unreachable.
	var dialErrs []error
	dialer := &net.Dialer{}
	for _, ip := range addrs {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if err == nil {
			return conn, nil
		}
		dialErrs = append(dialErrs, err)
	}
	return nil, fmt.Errorf("netguard: dial %q: %w", host, errors.Join(dialErrs...))
}

// PublicOnly reports whether addr is outside every range the runtime must not
// reach on a model's behalf.
func PublicOnly(addr netip.Addr) bool {
	if !addr.IsValid() {
		return false
	}
	// Unmap first so ::ffff:127.0.0.1 is judged as 127.0.0.1.
	addr = addr.Unmap()
	switch {
	case addr.IsLoopback(),
		addr.IsPrivate(),
		addr.IsLinkLocalUnicast(),
		addr.IsLinkLocalMulticast(),
		addr.IsMulticast(),
		addr.IsUnspecified():
		return false
	}
	return !cgnat.Contains(addr) && !thisNetwork.Contains(addr)
}

var (
	cgnat       = netip.MustParsePrefix("100.64.0.0/10")
	thisNetwork = netip.MustParsePrefix("0.0.0.0/8")
)

// Client returns an HTTP client for untrusted URLs. It follows at most five
// redirects and every hop is dialled through the same checked dialer, so a
// public URL cannot redirect to a private one. The transport has no proxy
// because an environment proxy would make the request from somewhere the
// dialer cannot check.
func Client(timeout time.Duration) *http.Client {
	return ClientWithPolicy(timeout, nil)
}

// ClientWithPolicy is Client with a caller-chosen address policy. A nil policy
// means PublicOnly. It exists for an operator who explicitly allows one
// private endpoint (a development S3 on localhost); the host allowlist is
// still checked before the client is used.
func ClientWithPolicy(timeout time.Duration, allow func(netip.Addr) bool) *http.Client {
	d := &Dialer{Allow: allow}
	tr := &http.Transport{
		Proxy:                 nil,
		DialContext:           d.DialContext,
		MaxIdleConns:          4,
		IdleConnTimeout:       30 * time.Second,
		TLSHandshakeTimeout:   10 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	return &http.Client{
		Transport: tr,
		Timeout:   timeout,
		CheckRedirect: func(_ *http.Request, via []*http.Request) error {
			if len(via) > maxRedirects {
				return fmt.Errorf("netguard: stopped after %d redirects", maxRedirects)
			}
			return nil
		},
	}
}
