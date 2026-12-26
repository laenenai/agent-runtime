package toolgw

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/go-jose/go-jose/v4"

	"github.com/laenenai/agent-runtime/internal/baoauth"
)

// ErrCredentialUnavailable is returned when a provider's upstream credential
// cannot be resolved or is not implemented yet. It never carries secret
// material, a URL, a response body or a reason.
var ErrCredentialUnavailable = errors.New("toolgw: credential unavailable")

const (
	openBaoMount       = "toolgw"
	openBaoTimeout     = 5 * time.Second
	openBaoMaxResponse = 1 << 20

	secretRefreshInterval = 5 * time.Minute

	oauthTimeout      = 10 * time.Second
	oauthMaxResponse  = 1 << 20
	oauthRefreshSkew  = 60 * time.Second
	defaultTokenType  = "Bearer"
	oauthAssertionTTL = 60 * time.Second
)

// secretCache reads and caches provider secrets from OpenBao's KV v2 mount
// toolgw/. Values are cached in memory only and refreshed after the refresh
// interval. A failed refresh fails closed rather than serving a stale secret.
type secretCache struct {
	address string
	tokens  baoauth.TokenSource
	mount   string
	client  *http.Client
	now     func() time.Time
	refresh time.Duration

	mu      sync.Mutex
	secrets map[string]cachedSecret
}

type cachedSecret struct {
	value  string
	lastOK time.Time
}

type secretCacheConfig struct {
	Address     string
	Token       string
	TokenSource baoauth.TokenSource
	Mount       string
	Client      *http.Client
}

// newSecretCache configures the toolgw role's OpenBao reader. A completely
// empty configuration leaves provider secrets unavailable; a partial one is a
// configuration error rather than an unauthenticated client.
func newSecretCache(cfg secretCacheConfig, now func() time.Time) (*secretCache, error) {
	cfg.Address = strings.TrimSpace(cfg.Address)
	cfg.Token = strings.TrimSpace(cfg.Token)
	if cfg.Address == "" && cfg.Token == "" && cfg.TokenSource == nil {
		return nil, nil
	}
	if cfg.Address == "" {
		return nil, errors.New("toolgw: OpenBao address and auth are both required for provider secrets")
	}
	tokens := cfg.TokenSource
	if tokens == nil {
		if cfg.Token == "" {
			return nil, errors.New("toolgw: OpenBao address and auth are both required for provider secrets")
		}
		tokens = baoauth.StaticToken(cfg.Token)
	}
	u, err := url.Parse(cfg.Address)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") ||
		u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return nil, errors.New("toolgw: OpenBao address must be an http or https URL without userinfo, path, query or fragment")
	}
	if now == nil {
		now = time.Now
	}
	client := cfg.Client
	if client == nil {
		var err error
		client, err = baoauth.NewHTTPClient(os.Getenv("OPENBAO_CACERT"), openBaoTimeout)
		if err != nil {
			return nil, fmt.Errorf("toolgw: OpenBao HTTP client: %w", err)
		}
		// Provider credentials must never be exposed to an environment proxy;
		// preserve toolgw's direct-transport guardrail around the shared builder.
		transport, ok := client.Transport.(*http.Transport)
		if !ok {
			return nil, errors.New("toolgw: OpenBao HTTP client has unexpected transport")
		}
		transport.Proxy = nil
	}
	mount := cfg.Mount
	if strings.TrimSpace(mount) == "" {
		mount = openBaoMount
	}
	mount, err = baoauth.EscapeMount(mount)
	if err != nil {
		return nil, fmt.Errorf("toolgw: OPENBAO_TOOLGW_MOUNT: %w", err)
	}
	return &secretCache{
		address: strings.TrimRight(u.String(), "/"),
		tokens:  tokens,
		mount:   mount,
		client:  client,
		now:     now,
		refresh: secretRefreshInterval,
		secrets: make(map[string]cachedSecret),
	}, nil
}

func (c *secretCache) get(ctx context.Context, ref string) (string, error) {
	path, field, ok := splitSecretRef(ref)
	if !ok {
		return "", ErrCredentialUnavailable
	}
	now := c.now()
	c.mu.Lock()
	entry, cached := c.secrets[ref]
	if cached && now.Sub(entry.lastOK) < c.refresh && entry.value != "" {
		c.mu.Unlock()
		return entry.value, nil
	}
	c.mu.Unlock()

	value, err := c.readKV(ctx, path, field)
	if err != nil {
		return "", fmt.Errorf("%w: %w", ErrCredentialUnavailable, err)
	}
	c.mu.Lock()
	c.secrets[ref] = cachedSecret{value: value, lastOK: now}
	c.mu.Unlock()
	return value, nil
}

func splitSecretRef(ref string) (path, field string, ok bool) {
	if !validSecretRef(ref) {
		return "", "", false
	}
	path, field, _ = strings.Cut(ref, "#")
	path = strings.TrimPrefix(path, openBaoMount+"/")
	if path == "" || field == "" {
		return "", "", false
	}
	return path, field, true
}

// readKV reads one field from a KV v2 secret at toolgw/<path>. The response
// body, the field value and the OpenBao token never appear in an error.
func (c *secretCache) readKV(ctx context.Context, path, field string) (string, error) {
	segments := strings.Split(path, "/")
	for i := range segments {
		segments[i] = url.PathEscape(segments[i])
	}
	endpoint := c.address + "/v1/" + c.mount + "/data/" + strings.Join(segments, "/")
	reqCtx, cancel := context.WithTimeout(ctx, openBaoTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, endpoint, nil)
	if err != nil {
		return "", errors.New("request build failed")
	}
	req.Header.Set("Accept", "application/json")
	res, err := baoauth.Do(c.client, req, c.tokens)
	if err != nil {
		return "", errors.New("request failed")
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status %d", res.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, openBaoMaxResponse+1))
	if err != nil || len(body) > openBaoMaxResponse {
		return "", errors.New("response read failed")
	}
	var doc struct {
		Data struct {
			Data map[string]json.RawMessage `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", errors.New("response decode failed")
	}
	raw, ok := doc.Data.Data[field]
	if !ok {
		return "", errors.New("secret field missing")
	}
	var value string
	if err := json.Unmarshal(raw, &value); err != nil || value == "" {
		return "", errors.New("secret field unreadable")
	}
	return value, nil
}

// oauthCache holds client-credentials access tokens in memory, keyed by the
// provider's auth configuration so a config or secret-reference change never
// reuses a token minted for the old client.
type oauthCache struct {
	now func() time.Time

	mu     sync.Mutex
	tokens map[string]cachedOAuthToken
}

type cachedOAuthToken struct {
	value     string
	refreshAt time.Time
	expiresAt time.Time
	tokenType string
}

func newOAuthCache(now func() time.Time) *oauthCache {
	if now == nil {
		now = time.Now
	}
	return &oauthCache{now: now, tokens: make(map[string]cachedOAuthToken)}
}

func oauthCacheKey(prov Provider) string {
	a := prov.Auth
	scopes := strings.Join(a.Scopes, " ")
	return strings.Join([]string{
		prov.Name, string(a.Mode), a.TokenURL, a.ClientID,
		a.ClientSecretRef, a.ClientKeyRef, scopes,
	}, "\x00")
}

func (g *Gateway) oauthToken(ctx context.Context, prov Provider) (string, string, error) {
	if g.oauth == nil {
		return "", "", ErrCredentialUnavailable
	}
	key := oauthCacheKey(prov)
	now := g.oauth.now()
	g.oauth.mu.Lock()
	entry, ok := g.oauth.tokens[key]
	if ok && now.Before(entry.refreshAt) && now.Before(entry.expiresAt) && entry.value != "" {
		g.oauth.mu.Unlock()
		return entry.value, entry.tokenType, nil
	}
	g.oauth.mu.Unlock()

	value, tokenType, expiresAt, refreshAt, err := g.fetchOAuthToken(ctx, prov, now)
	if err != nil {
		return "", "", err
	}
	g.oauth.mu.Lock()
	g.oauth.tokens[key] = cachedOAuthToken{
		value: value, refreshAt: refreshAt, expiresAt: expiresAt, tokenType: tokenType,
	}
	g.oauth.mu.Unlock()
	return value, tokenType, nil
}

func (g *Gateway) fetchOAuthToken(ctx context.Context, prov Provider, now time.Time) (value, tokenType string, expiresAt, refreshAt time.Time, err error) {
	if err = checkEndpoint(prov.Auth.TokenURL, prov.Dev); err != nil {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	form := url.Values{}
	form.Set("grant_type", "client_credentials")
	form.Set("client_id", prov.Auth.ClientID)
	if len(prov.Auth.Scopes) > 0 {
		form.Set("scope", strings.Join(prov.Auth.Scopes, " "))
	}
	switch {
	case prov.Auth.ClientSecretRef != "":
		if g.secrets == nil {
			return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
		}
		secret, err := g.secrets.get(ctx, prov.Auth.ClientSecretRef)
		if err != nil {
			return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
		}
		form.Set("client_secret", secret)
	case prov.Auth.ClientKeyRef != "":
		assertion, err := g.clientAssertion(ctx, prov, now)
		if err != nil {
			return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", assertion)
	default:
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}

	reqCtx, cancel := context.WithTimeout(ctx, oauthTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodPost, prov.Auth.TokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	client := &http.Client{
		Transport: g.transport,
		Timeout:   oauthTimeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	res, err := client.Do(req)
	if err != nil {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	body, err := io.ReadAll(io.LimitReader(res.Body, oauthMaxResponse+1))
	if err != nil || len(body) > oauthMaxResponse {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	var doc struct {
		AccessToken string  `json:"access_token"`
		TokenType   string  `json:"token_type"`
		ExpiresIn   float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	if doc.AccessToken == "" || !printable(doc.AccessToken) || doc.ExpiresIn <= 0 {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	tokenType = doc.TokenType
	if tokenType == "" {
		tokenType = defaultTokenType
	}
	if !strings.EqualFold(tokenType, defaultTokenType) {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	lifetime := time.Duration(doc.ExpiresIn * float64(time.Second))
	if lifetime <= 0 {
		return "", "", time.Time{}, time.Time{}, ErrCredentialUnavailable
	}
	expiresAt = now.Add(lifetime)
	skew := oauthRefreshSkew
	if tenth := lifetime / 10; tenth < skew {
		skew = tenth
	}
	refreshAt = expiresAt.Add(-skew)
	return doc.AccessToken, defaultTokenType, expiresAt, refreshAt, nil
}

func formatAuthorization(tokenType, token string) string {
	return tokenType + " " + token
}

// providerHeaders builds the outbound headers and transport for a provider
// from its auth mode. The runtime token is forwarded only to a runtime_token
// provider whose name is the token's aud (TGW-6); for a metadata list request
// with a gateway-audience token it is omitted.
func (g *Gateway) providerHeaders(ctx context.Context, p *principal, prov Provider, forCall bool) (callHeaders, http.RoundTripper, error) {
	h := callHeaders{idempotency: p.idem}
	switch prov.Auth.Mode {
	case AuthNone:
		return h, nil, nil
	case AuthRuntimeToken:
		if p.claims.Target != prov.Name {
			if forCall {
				return callHeaders{}, nil, ErrCredentialUnavailable
			}
			return h, nil, nil
		}
		h.authorization = "Bearer " + p.raw
		h.agentContext = p.agentCtx
		return h, nil, nil
	case AuthBearer:
		if g.secrets == nil {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		token, err := g.secrets.get(ctx, prov.Auth.TokenRef)
		if err != nil || !printable(token) {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		h.authorization = "Bearer " + token
		return h, nil, nil
	case AuthMTLS:
		if g.secrets == nil {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		certPEM, err := g.secrets.get(ctx, prov.Auth.ClientCertRef)
		if err != nil {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		keyPEM, err := g.secrets.get(ctx, prov.Auth.ClientKeyRef)
		if err != nil {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		var caPEM string
		if prov.Auth.CARef != "" {
			caPEM, err = g.secrets.get(ctx, prov.Auth.CARef)
			if err != nil {
				return callHeaders{}, nil, ErrCredentialUnavailable
			}
		}
		base, err := g.mtlsTransport(certPEM, keyPEM, caPEM)
		if err != nil {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		return h, base, nil
	case AuthOAuthClientCredentials:
		token, tokenType, err := g.oauthToken(ctx, prov)
		if err != nil || !printable(token) {
			return callHeaders{}, nil, ErrCredentialUnavailable
		}
		h.authorization = formatAuthorization(tokenType, token)
		return h, nil, nil
	case AuthPerson:
		return callHeaders{}, nil, ErrCredentialUnavailable
	default:
		return callHeaders{}, nil, ErrCredentialUnavailable
	}
}

func (g *Gateway) mtlsTransport(certPEM, keyPEM, caPEM string) (*http.Transport, error) {
	cert, err := tls.X509KeyPair([]byte(certPEM), []byte(keyPEM))
	if err != nil {
		return nil, ErrCredentialUnavailable
	}
	cfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}
	if caPEM != "" {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM([]byte(caPEM)) {
			return nil, ErrCredentialUnavailable
		}
		cfg.RootCAs = pool
	}
	base := newUpstreamTransport(g.cfg.AllowLocal)
	base.TLSClientConfig = cfg
	return base, nil
}

// clientAssertion builds the RFC 7523 private_key_jwt assertion used as the
// OAuth client credential when a provider configures client_key_ref instead of
// client_secret_ref. The assertion is short-lived and never logged.
func (g *Gateway) clientAssertion(ctx context.Context, prov Provider, now time.Time) (string, error) {
	if g.secrets == nil {
		return "", ErrCredentialUnavailable
	}
	keyPEM, err := g.secrets.get(ctx, prov.Auth.ClientKeyRef)
	if err != nil {
		return "", ErrCredentialUnavailable
	}
	key, alg, err := parseClientKey([]byte(keyPEM))
	if err != nil {
		return "", ErrCredentialUnavailable
	}
	jti := make([]byte, 16)
	if _, err := rand.Read(jti); err != nil {
		return "", ErrCredentialUnavailable
	}
	claims := map[string]any{
		"iss": prov.Auth.ClientID,
		"sub": prov.Auth.ClientID,
		"aud": prov.Auth.TokenURL,
		"iat": now.Unix(),
		"exp": now.Add(oauthAssertionTTL).Unix(),
		"jti": hex.EncodeToString(jti),
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", ErrCredentialUnavailable
	}
	opts := (&jose.SignerOptions{}).WithType(jose.ContentType("JWT"))
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: alg, Key: key}, opts)
	if err != nil {
		return "", ErrCredentialUnavailable
	}
	signed, err := signer.Sign(payload)
	if err != nil {
		return "", ErrCredentialUnavailable
	}
	assertion, err := signed.CompactSerialize()
	if err != nil {
		return "", ErrCredentialUnavailable
	}
	return assertion, nil
}

func parseClientKey(data []byte) (any, jose.SignatureAlgorithm, error) {
	block, _ := pem.Decode(data)
	if block == nil {
		return nil, "", ErrCredentialUnavailable
	}
	var key any
	var err error
	switch block.Type {
	case "RSA PRIVATE KEY":
		key, err = x509.ParsePKCS1PrivateKey(block.Bytes)
	case "EC PRIVATE KEY":
		key, err = x509.ParseECPrivateKey(block.Bytes)
	default:
		key, err = x509.ParsePKCS8PrivateKey(block.Bytes)
	}
	if err != nil {
		return nil, "", ErrCredentialUnavailable
	}
	switch k := key.(type) {
	case *rsa.PrivateKey:
		return k, jose.RS256, nil
	case *ecdsa.PrivateKey:
		switch k.Curve.Params().BitSize {
		case 256:
			return k, jose.ES256, nil
		case 384:
			return k, jose.ES384, nil
		case 521:
			return k, jose.ES512, nil
		default:
			return nil, "", ErrCredentialUnavailable
		}
	case ed25519.PrivateKey:
		return k, jose.EdDSA, nil
	default:
		return nil, "", ErrCredentialUnavailable
	}
}
