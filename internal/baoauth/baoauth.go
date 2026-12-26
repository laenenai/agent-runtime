// Package baoauth supplies OpenBao HTTP clients and bearer-token sources.
// Static tokens preserve the original deployment configuration; Kubernetes
// authentication reads the projected service-account JWT on every login and
// re-authenticates before the client-token lease expires. No token, JWT or
// OpenBao response body is included in a log line or error.
package baoauth

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"
)

const (
	// DefaultJWTFile is Kubernetes' projected service-account token path.
	DefaultJWTFile = "/var/run/secrets/kubernetes.io/serviceaccount/token"
	defaultTimeout = 10 * time.Second
	maxResponse    = 1 << 20
	maxLeaseSecs   = int64((1<<63 - 1) / int64(time.Second))
)

// ErrTokenUnavailable reports that no usable OpenBao client token could be
// obtained. Callers must fail the protected operation rather than send an
// unauthenticated request or use a fallback credential.
var ErrTokenUnavailable = errors.New("baoauth: token unavailable")

var productionStaticWarning sync.Once

// Config configures an OpenBao token source. Token is used only when Auth is
// empty or "token". HTTPClient is primarily useful for tests; Kubernetes auth
// otherwise builds one with NewHTTPClient using CACert.
type Config struct {
	Address    string
	Token      string
	Auth       string
	K8SMount   string
	K8SRole    string
	K8SJWTFile string
	CACert     string
	Timeout    time.Duration
	HTTPClient *http.Client
	Logger     *slog.Logger
	Production bool
	Now        func() time.Time
}

// String redacts the token and omits the address entirely: even a rejected
// address must not leak userinfo through a formatted configuration.
func (c Config) String() string { return "baoauth.Config(redacted)" }

// Format makes every fmt verb produce the redacted representation.
func (c Config) Format(s fmt.State, _ rune) { _, _ = io.WriteString(s, c.String()) }

// MarshalJSON prevents encoding/json from reaching the exported Token field.
func (c Config) MarshalJSON() ([]byte, error) { return json.Marshal(c.String()) }

// LogValue keeps structured logs redacted as well.
func (c Config) LogValue() slog.Value { return slog.StringValue(c.String()) }

// ConfigFromEnv reads the OpenBao environment shared by the runtime clients.
func ConfigFromEnv() Config {
	return Config{
		Address:    os.Getenv("OPENBAO_ADDR"),
		Token:      os.Getenv("OPENBAO_TOKEN"),
		Auth:       os.Getenv("OPENBAO_AUTH"),
		K8SMount:   os.Getenv("OPENBAO_K8S_MOUNT"),
		K8SRole:    os.Getenv("OPENBAO_K8S_ROLE"),
		K8SJWTFile: os.Getenv("OPENBAO_K8S_JWT_FILE"),
		CACert:     os.Getenv("OPENBAO_CACERT"),
		Production: strings.EqualFold(strings.TrimSpace(os.Getenv("RUNTIME_ENV")), "production"),
	}
}

// TokenSource returns a current OpenBao client token.
type TokenSource interface {
	Token(ctx context.Context) (string, error)
}

type staticTokenSource struct {
	mu     sync.RWMutex
	token  *string
	closed bool
}

// StaticToken adapts an existing static token to TokenSource. Validation stays
// with the consuming constructor, preserving its original configuration rules.
func StaticToken(token string) TokenSource {
	value := token
	return &staticTokenSource{token: &value}
}

func (s *staticTokenSource) Token(ctx context.Context) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.closed || s.token == nil || *s.token == "" {
		return "", ErrTokenUnavailable
	}
	return *s.token, nil
}

// Close releases the static token and prevents further use. It is idempotent.
func (s *staticTokenSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.token = nil
	return nil
}

// NewTokenSource selects static-token or Kubernetes authentication.
func NewTokenSource(cfg Config) (TokenSource, error) {
	switch strings.ToLower(strings.TrimSpace(cfg.Auth)) {
	case "", "token":
		if strings.TrimSpace(cfg.Token) == "" {
			return nil, errors.New("baoauth: OPENBAO_TOKEN is required for token auth")
		}
		if cfg.Production {
			productionStaticWarning.Do(func() {
				logger := cfg.Logger
				if logger == nil {
					logger = slog.Default()
				}
				logger.Warn("OpenBao static-token auth is allowed for compatibility but remains security finding S-14")
			})
		}
		return StaticToken(cfg.Token), nil
	case "kubernetes":
		address, err := openBaoAddress(cfg.Address)
		if err != nil {
			return nil, err
		}
		mount, err := EscapeMount(cfg.K8SMount)
		if err != nil || cfg.K8SMount == "" {
			return nil, errors.New("baoauth: OPENBAO_K8S_MOUNT must be a usable mount path")
		}
		if strings.TrimSpace(cfg.K8SRole) == "" {
			return nil, errors.New("baoauth: OPENBAO_K8S_ROLE is required for Kubernetes auth")
		}
		jwtFile := cfg.K8SJWTFile
		if jwtFile == "" {
			jwtFile = DefaultJWTFile
		}
		client := cfg.HTTPClient
		if client == nil {
			client, err = NewHTTPClient(cfg.CACert, cfg.Timeout)
			if err != nil {
				return nil, err
			}
		}
		now := cfg.Now
		if now == nil {
			now = time.Now
		}
		return &kubernetesTokenSource{
			address: address, mount: mount, role: cfg.K8SRole, jwtFile: jwtFile,
			client: client, logger: cfg.Logger, now: now,
		}, nil
	default:
		return nil, errors.New("baoauth: OPENBAO_AUTH must be token or kubernetes")
	}
}

type kubernetesTokenSource struct {
	address string
	mount   string
	role    string
	jwtFile string
	client  *http.Client
	logger  *slog.Logger
	now     func() time.Time

	mu        sync.Mutex
	token     *string
	refreshAt time.Time
	expiresAt time.Time
	closed    bool
}

func (s *kubernetesTokenSource) Token(ctx context.Context) (string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := s.now()
	if s.closed {
		return "", ErrTokenUnavailable
	}
	if s.token != nil && *s.token != "" && now.Before(s.refreshAt) && now.Before(s.expiresAt) {
		return *s.token, nil
	}
	return s.loginLocked(ctx)
}

// Close releases the current client token and idle login connections. The
// owning OpenBao adapter prevents later operations through its own closed flag.
func (s *kubernetesTokenSource) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.closed = true
	s.token = nil
	s.refreshAt = time.Time{}
	s.expiresAt = time.Time{}
	s.client.CloseIdleConnections()
	return nil
}

func (s *kubernetesTokenSource) Relogin(ctx context.Context) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed {
		return ErrTokenUnavailable
	}
	s.token = nil
	s.refreshAt = time.Time{}
	s.expiresAt = time.Time{}
	_, err := s.loginLocked(ctx)
	return err
}

func (s *kubernetesTokenSource) loginLocked(ctx context.Context) (string, error) {
	token, _, err := s.login(ctx)
	return token, err
}

// login is separate from loginLocked only to keep the state update small. The
// caller holds s.mu, so concurrent readers cannot observe a partial lease.
func (s *kubernetesTokenSource) login(ctx context.Context) (string, time.Time, error) {
	jwt, err := os.ReadFile(s.jwtFile) //nolint:gosec // JWTFile is operator configuration
	if err != nil {
		return s.loginFailed()
	}
	defer clear(jwt)
	if len(bytes.TrimSpace(jwt)) == 0 {
		return s.loginFailed()
	}
	payload, err := json.Marshal(struct {
		Role string `json:"role"`
		JWT  string `json:"jwt"`
	}{Role: s.role, JWT: string(jwt)})
	if err != nil {
		return s.loginFailed()
	}
	defer clear(payload)
	reqCtx, cancel := context.WithTimeout(ctx, defaultTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, //nolint:gosec // validated operator-configured OpenBao endpoint
		s.address+"/v1/auth/"+s.mount+"/login", bytes.NewReader(payload))
	if err != nil {
		return s.loginFailed()
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	res, err := s.client.Do(req) //nolint:gosec // validated OpenBao login URL
	if err != nil {
		return s.loginFailed()
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return s.loginFailed()
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	if err != nil || len(raw) > maxResponse {
		return s.loginFailed()
	}
	defer clear(raw)
	var doc struct {
		Auth struct {
			ClientToken   string `json:"client_token"`
			LeaseDuration int64  `json:"lease_duration"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil || doc.Auth.ClientToken == "" ||
		doc.Auth.LeaseDuration <= 0 || doc.Auth.LeaseDuration > maxLeaseSecs {
		return s.loginFailed()
	}
	now := s.now()
	lease := time.Duration(doc.Auth.LeaseDuration) * time.Second
	token := doc.Auth.ClientToken
	s.token = &token
	s.expiresAt = now.Add(lease)
	s.refreshAt = now.Add(refreshDelay(lease))
	if s.logger != nil {
		s.logger.Info("OpenBao Kubernetes login succeeded")
	}
	return token, s.refreshAt, nil
}

func (s *kubernetesTokenSource) loginFailed() (string, time.Time, error) {
	s.token = nil
	s.refreshAt = time.Time{}
	s.expiresAt = time.Time{}
	if s.logger != nil {
		s.logger.Warn("OpenBao Kubernetes login failed")
	}
	return "", time.Time{}, ErrTokenUnavailable
}

func refreshDelay(lease time.Duration) time.Duration {
	base := 2 * lease / 3
	spread := lease / 20
	if spread > 0 {
		base += time.Duration(rand.Int64N(int64(spread)*2+1)) - spread //nolint:gosec // jitter is not security-sensitive
	}
	if base <= 0 {
		base = time.Nanosecond
	}
	if base >= lease {
		base = lease - time.Nanosecond
	}
	return base
}

// Do authenticates one request. Kubernetes auth re-logs in and retries once
// after a 403; static-token behavior remains a single request. A request body
// is replayed only through http.Request.GetBody.
func Do(client *http.Client, req *http.Request, source TokenSource) (*http.Response, error) {
	if client == nil || req == nil || source == nil {
		return nil, ErrTokenUnavailable
	}
	res, err := doOnce(client, req, source)
	if err != nil || res.StatusCode != http.StatusForbidden {
		return res, err
	}
	reloginer, ok := source.(interface{ Relogin(context.Context) error })
	if !ok {
		return res, nil
	}
	retry := req.Clone(req.Context())
	if req.Body != nil {
		if req.GetBody == nil {
			return res, nil
		}
		body, err := req.GetBody()
		if err != nil {
			return res, nil
		}
		retry.Body = body
	}
	_ = res.Body.Close()
	if err := reloginer.Relogin(req.Context()); err != nil {
		return nil, ErrTokenUnavailable
	}
	return doOnce(client, retry, source)
}

func doOnce(client *http.Client, req *http.Request, source TokenSource) (*http.Response, error) {
	token, err := source.Token(req.Context())
	if err != nil || token == "" {
		return nil, ErrTokenUnavailable
	}
	req.Header.Set("X-Vault-Token", token)
	return client.Do(req) //nolint:gosec // consumers validate and escape every OpenBao path
}

// NewHTTPClient builds the common OpenBao client. When caFile is non-empty,
// RootCAs is a new pool containing only that file's PEM roots, never the
// system pool. Redirects are refused so a token cannot cross origins.
func NewHTTPClient(caFile string, timeout time.Duration) (*http.Client, error) {
	if timeout <= 0 {
		timeout = defaultTimeout
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if caFile != "" {
		pem, err := os.ReadFile(caFile) //nolint:gosec // CACert is operator configuration
		if err != nil {
			return nil, fmt.Errorf("baoauth: read CA certificate: %w", err)
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(pem) {
			return nil, errors.New("baoauth: CA certificate file contains no PEM certificates")
		}
		tlsConfig.RootCAs = roots
	}
	transport := http.DefaultTransport.(*http.Transport).Clone()
	transport.TLSClientConfig = tlsConfig
	return &http.Client{
		Transport: transport,
		Timeout:   timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}, nil
}

// EscapeMount validates a mount path and escapes each segment for a URL. A
// slash-only value means the caller's default, matching the transit adapter's
// existing configuration behavior.
func EscapeMount(configured string) (string, error) {
	trimmed := strings.Trim(strings.TrimSpace(configured), "/")
	if trimmed == "" {
		return "", errors.New("baoauth: mount path is empty")
	}
	segments := strings.Split(trimmed, "/")
	escaped := make([]string, 0, len(segments))
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return "", errors.New("baoauth: mount path has an invalid segment")
		}
		for _, r := range segment {
			if r < 0x20 || r == 0x7f {
				return "", errors.New("baoauth: mount path contains a control character")
			}
		}
		escaped = append(escaped, url.PathEscape(segment))
	}
	return strings.Join(escaped, "/"), nil
}

func openBaoAddress(raw string) (string, error) {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return "", errors.New("baoauth: OPENBAO_ADDR must be an http or https URL without userinfo, path, query or fragment")
	}
	return strings.TrimRight(u.String(), "/"), nil
}
