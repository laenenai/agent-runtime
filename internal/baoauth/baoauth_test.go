package baoauth

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type testClock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *testClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *testClock) Advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func writeJWT(t *testing.T, path, value string) {
	t.Helper()
	if err := os.WriteFile(path, []byte(value), 0o600); err != nil {
		t.Fatalf("write JWT fixture: %v", err)
	}
}

func newClientRequest(t *testing.T, method, url string, body io.Reader) *http.Request {
	t.Helper()
	req, err := http.NewRequestWithContext(t.Context(), method, url, body)
	if err != nil {
		t.Fatalf("build request: %v", err)
	}
	return req
}

func k8sConfig(address, jwtFile string, now func() time.Time) Config {
	return Config{
		Address: address, Auth: "kubernetes", K8SMount: "kubernetes-pn55",
		K8SRole: "ar-runtime", K8SJWTFile: jwtFile, Now: now,
	}
}

func TestK8sLoginSendsRoleAndJWT(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	writeJWT(t, jwtFile, "JWT-LOGIN-CANARY")
	var gotPath, gotRole, gotJWT string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		var body struct {
			Role string `json:"role"`
			JWT  string `json:"jwt"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode login request: %v", err)
		}
		gotRole, gotJWT = body.Role, body.JWT
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": "CLIENT-TOKEN-ONE", "lease_duration": 3600},
		})
	}))
	t.Cleanup(srv.Close)

	source, err := NewTokenSource(k8sConfig(srv.URL, jwtFile, time.Now))
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	token, err := source.Token(t.Context())
	if err != nil || token != "CLIENT-TOKEN-ONE" {
		t.Fatalf("Token = (%q, %v), want the login client token", token, err)
	}
	if gotPath != "/v1/auth/kubernetes-pn55/login" {
		t.Errorf("login path = %q", gotPath)
	}
	if gotRole != "ar-runtime" || gotJWT != "JWT-LOGIN-CANARY" {
		t.Errorf("login role/JWT = %q/%q", gotRole, gotJWT)
	}
}

func TestK8sReloginOnExpiryRereadsJWT(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	writeJWT(t, jwtFile, "JWT-BEFORE-ROTATION")
	clk := &testClock{now: time.Unix(1_000_000, 0)}
	var mu sync.Mutex
	var jwts []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			JWT string `json:"jwt"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("decode login request: %v", err)
		}
		mu.Lock()
		jwts = append(jwts, body.JWT)
		login := len(jwts)
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"auth": map[string]any{"client_token": "CLIENT-TOKEN-" + strconv.Itoa(login), "lease_duration": 120},
		})
	}))
	t.Cleanup(srv.Close)

	source, err := NewTokenSource(k8sConfig(srv.URL, jwtFile, clk.Now))
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	if _, err := source.Token(t.Context()); err != nil {
		t.Fatalf("initial Token: %v", err)
	}
	writeJWT(t, jwtFile, "JWT-AFTER-ROTATION")
	clk.Advance(2 * time.Minute)
	token, err := source.Token(t.Context())
	if err != nil || token != "CLIENT-TOKEN-2" {
		t.Fatalf("renewed Token = (%q, %v), want the second client token", token, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(jwts) != 2 || jwts[0] != "JWT-BEFORE-ROTATION" || jwts[1] != "JWT-AFTER-ROTATION" {
		t.Fatalf("login JWTs = %q, want both projected-token generations", jwts)
	}
}

func TestK8sLoginFailureFailsClosed(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	writeJWT(t, jwtFile, "JWT-FAILURE-CANARY")
	var logins atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		logins.Add(1)
		w.WriteHeader(http.StatusForbidden)
		_, _ = io.WriteString(w, `{"errors":["RESPONSE-BODY-CANARY"]}`)
	}))
	t.Cleanup(srv.Close)
	source, err := NewTokenSource(k8sConfig(srv.URL, jwtFile, time.Now))
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	if token, err := source.Token(t.Context()); token != "" || !errors.Is(err, ErrTokenUnavailable) {
		t.Fatalf("Token = (%q, %v), want empty and ErrTokenUnavailable", token, err)
	} else {
		for _, canary := range []string{"JWT-FAILURE-CANARY", "RESPONSE-BODY-CANARY"} {
			if strings.Contains(err.Error(), canary) {
				t.Errorf("login error contains forbidden canary %q", canary)
			}
		}
	}
	source, err = NewTokenSource(k8sConfig(srv.URL, jwtFile, time.Now))
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	logins.Store(0)
	req := newClientRequest(t, http.MethodGet, srv.URL+"/v1/runtime/data/telemetry/tenancy-tag", nil)
	res, err := Do(srv.Client(), req, source)
	got := logins.Load()
	if res != nil {
		_ = res.Body.Close()
	}
	if res != nil || !errors.Is(err, ErrTokenUnavailable) || got != 1 {
		t.Fatalf("Do = (%v, %v), logins %d; want no data request after one failed login", res, err, got)
	}
}

func TestK8sReloginOn403Once(t *testing.T) {
	t.Run("retry succeeds", func(t *testing.T) {
		jwtFile := filepath.Join(t.TempDir(), "token")
		writeJWT(t, jwtFile, "JWT-403-CANARY")
		var logins, reads atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v1/auth/") {
				n := logins.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"auth": map[string]any{"client_token": map[int32]string{1: "EXPIRED-TOKEN", 2: "FRESH-TOKEN"}[n], "lease_duration": 3600},
				})
				return
			}
			reads.Add(1)
			if r.Header.Get("X-Vault-Token") != "FRESH-TOKEN" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			w.WriteHeader(http.StatusNoContent)
		}))
		t.Cleanup(srv.Close)
		source, err := NewTokenSource(k8sConfig(srv.URL, jwtFile, time.Now))
		if err != nil {
			t.Fatal(err)
		}
		req := newClientRequest(t, http.MethodGet, srv.URL+"/v1/runtime/data/key", nil)
		res, err := Do(srv.Client(), req, source)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusNoContent || logins.Load() != 2 || reads.Load() != 2 {
			t.Fatalf("status/logins/reads = %d/%d/%d", res.StatusCode, logins.Load(), reads.Load())
		}
	})

	t.Run("second forbidden is final", func(t *testing.T) {
		jwtFile := filepath.Join(t.TempDir(), "token")
		writeJWT(t, jwtFile, "JWT-403-CANARY")
		var logins, reads atomic.Int32
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/v1/auth/") {
				n := logins.Add(1)
				_ = json.NewEncoder(w).Encode(map[string]any{
					"auth": map[string]any{"client_token": map[int32]string{1: "EXPIRED-TOKEN", 2: "STILL-BAD-TOKEN"}[n], "lease_duration": 3600},
				})
				return
			}
			reads.Add(1)
			w.WriteHeader(http.StatusForbidden)
		}))
		t.Cleanup(srv.Close)
		source, err := NewTokenSource(k8sConfig(srv.URL, jwtFile, time.Now))
		if err != nil {
			t.Fatal(err)
		}
		req := newClientRequest(t, http.MethodGet, srv.URL+"/v1/runtime/data/key", nil)
		res, err := Do(srv.Client(), req, source)
		if err != nil {
			t.Fatalf("Do: %v", err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusForbidden || logins.Load() != 2 || reads.Load() != 2 {
			t.Fatalf("status/logins/reads = %d/%d/%d, want one retry only", res.StatusCode, logins.Load(), reads.Load())
		}
	})
}

// TestConcurrent403SingleRelogin (review: a 403 re-login is keyed to the
// token that failed): a burst of requests all rejected on one token shares
// exactly one re-login. The first caller logs in, the rest reuse the newer
// token without another round trip, and every request retries once with it.
// The server holds every first attempt until the whole burst is in flight,
// so all of them are keyed to token v1.
func TestConcurrent403SingleRelogin(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	writeJWT(t, jwtFile, "JWT-CONCURRENCY-CANARY")
	var logins, reads, rejected atomic.Int32
	const requests = 20
	var burst sync.WaitGroup
	burst.Add(requests)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/v1/auth/") {
			n := logins.Add(1)
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{
					"client_token":   map[int32]string{1: "TOKEN-V1", 2: "TOKEN-V2"}[n],
					"lease_duration": 3600,
				},
			})
			return
		}
		reads.Add(1)
		if r.Header.Get("X-Vault-Token") != "TOKEN-V2" {
			rejected.Add(1)
			burst.Done()
			burst.Wait()
			w.WriteHeader(http.StatusForbidden)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	source, err := NewTokenSource(k8sConfig(srv.URL, jwtFile, time.Now))
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	if _, err := source.Token(t.Context()); err != nil {
		t.Fatalf("initial Token: %v", err)
	}
	if logins.Load() != 1 {
		t.Fatalf("logins = %d before the burst, want 1", logins.Load())
	}

	reqs := make([]*http.Request, requests)
	for i := range reqs {
		reqs[i] = newClientRequest(t, http.MethodGet, srv.URL+"/v1/runtime/data/key", nil)
	}
	statuses := make([]int, requests)
	errs := make([]error, requests)
	var wg sync.WaitGroup
	for i := range requests {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			res, err := Do(srv.Client(), reqs[i], source)
			if err != nil {
				errs[i] = err
				return
			}
			defer func() { _ = res.Body.Close() }()
			statuses[i] = res.StatusCode
		}(i)
	}
	wg.Wait()
	for i := range requests {
		if errs[i] != nil {
			t.Errorf("request %d: %v", i, errs[i])
			continue
		}
		if statuses[i] != http.StatusNoContent {
			t.Errorf("request %d: status = %d, want one retry to succeed", i, statuses[i])
		}
	}
	if got := logins.Load(); got != 2 {
		t.Errorf("logins = %d, want exactly 2 (one re-login for the whole burst)", got)
	}
	if got := reads.Load(); got != 2*requests {
		t.Errorf("reads = %d, want %d (one attempt and one retry per request)", got, 2*requests)
	}
	if got := rejected.Load(); got != requests {
		t.Errorf("first attempts rejected on token v1 = %d, want %d", got, requests)
	}
	// A re-login keyed to the already-rejected token must reuse the newer
	// token instead of logging in again.
	if reloginer, ok := source.(interface {
		Relogin(context.Context, string) error
	}); ok {
		if err := reloginer.Relogin(t.Context(), "TOKEN-V1"); err != nil {
			t.Errorf("Relogin with the superseded token: %v", err)
		}
		if got := logins.Load(); got != 2 {
			t.Errorf("logins = %d after reusing the newer token, want still 2", got)
		}
	}
}

// TestTokenUnavailableKeepsContextErrors (review: context errors stay
// distinguishable): when a request's context is cancelled or its deadline is
// over, the token-unavailable error still reports both the sentinel and the
// context cause, for the static source and the Kubernetes login alike.
func TestTokenUnavailableKeepsContextErrors(t *testing.T) {
	for _, tc := range []struct {
		name   string
		expire func(context.Context) context.Context
		want   error
	}{
		{"canceled", func(parent context.Context) context.Context {
			ctx, cancel := context.WithCancel(parent)
			cancel()
			return ctx
		}, context.Canceled},
		{"deadline exceeded", func(parent context.Context) context.Context {
			ctx, cancel := context.WithTimeout(parent, -time.Second)
			defer cancel()
			return ctx
		}, context.DeadlineExceeded},
	} {
		t.Run("static token "+tc.name, func(t *testing.T) {
			req := newClientRequest(t, http.MethodGet, "http://127.0.0.1:1/v1/runtime/data/key", nil).
				WithContext(tc.expire(t.Context()))
			res, err := Do(&http.Client{}, req, StaticToken("STATIC-TOKEN"))
			if res != nil {
				_ = res.Body.Close()
			}
			if !errors.Is(err, ErrTokenUnavailable) || !errors.Is(err, tc.want) {
				t.Fatalf("Do error = %v, want both ErrTokenUnavailable and %v", err, tc.want)
			}
		})
		t.Run("kubernetes login "+tc.name, func(t *testing.T) {
			jwtFile := filepath.Join(t.TempDir(), "token")
			writeJWT(t, jwtFile, "JWT-CTX-CANARY")
			source, err := NewTokenSource(k8sConfig("http://127.0.0.1:1", jwtFile, time.Now))
			if err != nil {
				t.Fatalf("NewTokenSource: %v", err)
			}
			req := newClientRequest(t, http.MethodGet, "http://127.0.0.1:1/v1/runtime/data/key", nil).
				WithContext(tc.expire(t.Context()))
			res, err := Do(&http.Client{}, req, source)
			if res != nil {
				_ = res.Body.Close()
			}
			if !errors.Is(err, ErrTokenUnavailable) || !errors.Is(err, tc.want) {
				t.Fatalf("Do error = %v, want both ErrTokenUnavailable and %v", err, tc.want)
			}
		})
	}
}

// TestNewHTTPClientSetsNoProxy pins the shared builder's direct transport,
// which every OpenBao client and the Kubernetes login share: it must not
// select a proxy at all. The behavioural cross-client check runs in
// internal/toolgw's child process, because net/http reads HTTP(S)_PROXY once
// per process and cannot be re-read in-process here.
func TestNewHTTPClientSetsNoProxy(t *testing.T) {
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:9999")
	t.Setenv("HTTPS_PROXY", "http://proxy.invalid:9999")
	client, err := NewHTTPClient("", 5*time.Second)
	if err != nil {
		t.Fatalf("NewHTTPClient: %v", err)
	}
	t.Cleanup(client.CloseIdleConnections)
	transport, ok := client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("transport type = %T, want *http.Transport", client.Transport)
	}
	if transport.Proxy != nil {
		t.Fatal("the shared OpenBao transport must never select a proxy")
	}
}

// TestCACertOnlyTrustsGivenCA (review: the test must be able to tell a
// fresh pool from the system roots plus the CA). The server presents a
// certificate from CA X, and CA X is injected into the "system" roots
// through the systemCertPool seam. A client that built its trust from the
// system roots plus OPENBAO_CACERT would still reach the server; a fresh
// pool holding only the configured CA must refuse.
func TestCACertOnlyTrustsGivenCA(t *testing.T) {
	caX, serverCert := newCAAndServerCert(t, "server")
	caY, _ := newCAAndServerCert(t, "configured")
	srv := newTLSServer(t, serverCert)
	prev := systemCertPool
	systemCertPool = func() (*x509.CertPool, error) {
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(caX) {
			return nil, errors.New("the injected system CA PEM was not parsed")
		}
		return pool, nil
	}
	t.Cleanup(func() { systemCertPool = prev })

	caFileFor := func(t *testing.T, pem []byte) string {
		t.Helper()
		caFile := filepath.Join(t.TempDir(), "openbao-ca.pem")
		if err := os.WriteFile(caFile, pem, 0o600); err != nil {
			t.Fatal(err)
		}
		return caFile
	}

	t.Run("a configured CA does not inherit the system roots", func(t *testing.T) {
		t.Setenv("OPENBAO_CACERT", caFileFor(t, caY))
		client, err := NewHTTPClient(os.Getenv("OPENBAO_CACERT"), 5*time.Second)
		if err != nil {
			t.Fatalf("NewHTTPClient: %v", err)
		}
		t.Cleanup(client.CloseIdleConnections)
		req := newClientRequest(t, http.MethodGet, srv.URL+"/v1/sys/health", nil)
		res, err := client.Do(req)
		if err == nil {
			_ = res.Body.Close()
			t.Fatal("the server certificate was trusted through the system roots")
		}
	})

	t.Run("the configured CA itself is trusted", func(t *testing.T) {
		t.Setenv("OPENBAO_CACERT", caFileFor(t, caX))
		client, err := NewHTTPClient(os.Getenv("OPENBAO_CACERT"), 5*time.Second)
		if err != nil {
			t.Fatalf("NewHTTPClient: %v", err)
		}
		t.Cleanup(client.CloseIdleConnections)
		req := newClientRequest(t, http.MethodGet, srv.URL+"/v1/sys/health", nil)
		res, err := client.Do(req)
		if err != nil {
			t.Fatalf("the configured CA was not trusted: %v", err)
		}
		_ = res.Body.Close()
	})
}

func TestDefaultsUnchanged(t *testing.T) {
	var gotMethod, gotPath, gotToken string
	var gotBody []byte
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotMethod, gotPath, gotToken = r.Method, r.URL.RequestURI(), r.Header.Get("X-Vault-Token")
		gotBody, _ = io.ReadAll(r.Body)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OPENBAO_AUTH", "")
	t.Setenv("RUNTIME_ENV", "")
	cfg := ConfigFromEnv()
	cfg.Token = "STATIC-TOKEN"
	source, err := NewTokenSource(cfg)
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	const payload = `{"data":{"key":"value"}}`
	req := newClientRequest(t, http.MethodPost, srv.URL+"/v1/model-keys/data/kin?version=1", strings.NewReader(payload))
	req.Header.Set("Content-Type", "application/json")
	res, err := Do(srv.Client(), req, source)
	if err != nil {
		t.Fatalf("Do: %v", err)
	}
	_ = res.Body.Close()
	if gotMethod != http.MethodPost || gotPath != "/v1/model-keys/data/kin?version=1" ||
		gotToken != "STATIC-TOKEN" || string(gotBody) != payload {
		t.Fatalf("default request changed: method/path/token/body = %q %q %q %q", gotMethod, gotPath, gotToken, gotBody)
	}
}

//nolint:gosec // every credential in this function is a disclosure canary
func TestNoSecretInLogs(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	writeJWT(t, jwtFile, "JWT-LOG-ONE")
	clk := &testClock{now: time.Unix(1_000_000, 0)}
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	var login atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		switch login.Add(1) {
		case 1:
			_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:gosec // test canary, not a credential
				"auth": map[string]any{"client_token": "CLIENT-LOG-ONE", "lease_duration": 120},
			})
		case 2:
			_ = json.NewEncoder(w).Encode(map[string]any{ //nolint:gosec // test canary, not a credential
				"auth": map[string]any{"client_token": "CLIENT-LOG-TWO", "lease_duration": 120},
			})
		default:
			w.WriteHeader(http.StatusForbidden)
			_, _ = io.WriteString(w, `{"errors":["RESPONSE-LOG-CANARY"],"auth":{"client_token":"CLIENT-LOG-FAIL"}}`)
		}
	}))
	t.Cleanup(srv.Close)
	cfg := k8sConfig(srv.URL, jwtFile, clk.Now)
	cfg.Logger = logger
	source, err := NewTokenSource(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := source.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	writeJWT(t, jwtFile, "JWT-LOG-TWO")
	clk.Advance(2 * time.Minute)
	if _, err := source.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	clk.Advance(2 * time.Minute)
	if _, err := source.Token(t.Context()); !errors.Is(err, ErrTokenUnavailable) {
		t.Fatalf("failed renewal error = %v", err)
	}
	for _, canary := range []string{
		"JWT-LOG-ONE", "JWT-LOG-TWO", "CLIENT-LOG-ONE", "CLIENT-LOG-TWO", "CLIENT-LOG-FAIL", "RESPONSE-LOG-CANARY",
	} {
		if strings.Contains(logs.String(), canary) {
			t.Errorf("logs contain forbidden canary %q", canary)
		}
	}
}

//nolint:gosec // the static token is a disclosure canary, not a credential
func TestStaticTokenProductionWarnsOnce(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, nil))
	logger.Info("test configuration", "config", Config{Token: "STATIC-LOG-CANARY"}) //nolint:gosec // test canary
	source, err := NewTokenSource(Config{Token: "STATIC-LOG-CANARY", Production: true, Logger: logger})
	if err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if _, err := source.Token(t.Context()); err != nil {
			t.Fatal(err)
		}
	}
	secondClient, err := NewTokenSource(Config{Token: "STATIC-LOG-CANARY", Production: true, Logger: logger}) //nolint:gosec // test canary
	if err != nil {
		t.Fatal(err)
	}
	if _, err := secondClient.Token(t.Context()); err != nil {
		t.Fatal(err)
	}
	if got := strings.Count(logs.String(), "S-14"); got != 1 {
		t.Fatalf("S-14 warnings = %d, want 1; logs %q", got, logs.String())
	}
	if strings.Contains(logs.String(), "STATIC-LOG-CANARY") {
		t.Fatal("the static token appeared in logs")
	}
}

func newCAAndServerCert(t *testing.T, name string) (caPEM []byte, server tls.Certificate) {
	t.Helper()
	caPub, caKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	caTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: name + " CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, caPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatal(err)
	}
	serverPub, serverKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	leafTemplate := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IPAddresses: []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTemplate, ca, serverPub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	leafPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
	keyDER, err := x509.MarshalPKCS8PrivateKey(serverKey)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	server, err = tls.X509KeyPair(leafPEM, keyPEM)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), server
}

func newTLSServer(t *testing.T, cert tls.Certificate) *httptest.Server {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv
}
