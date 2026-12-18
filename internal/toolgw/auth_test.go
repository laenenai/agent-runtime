package toolgw_test

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/toolgw"
)

func defaultPolicy() *toolgw.ToolPolicy {
	return &toolgw.ToolPolicy{Risk: toolgw.RiskRead, Approval: toolgw.ApprovalNone}
}

func localGrant() []toolgw.Grant {
	return []toolgw.Grant{{App: toolgw.LocalApp, Tenants: []string{"*"}}}
}

// callProviderEventually waits for the provider watch to see the record and
// returns the tool-call result.
func callProviderEventually(t *testing.T, e *env, token, tool string) *mcp.CallToolResult {
	t.Helper()
	var res *mcp.CallToolResult
	var err error
	eventually(t, "provider call", func() bool {
		res, err = e.call(token, tool, map[string]any{}, nil)
		return err == nil && res != nil
	})
	return res
}

// assertNoHeaderContains fails if any recorded request header carries token.
func assertNoHeaderContains(t *testing.T, headers []http.Header, token string) {
	t.Helper()
	if token == "" {
		return
	}
	for _, h := range headers {
		for name, values := range h {
			for _, v := range values {
				if strings.Contains(v, token) {
					t.Errorf("header %s carried the runtime token", name)
				}
			}
		}
	}
}

func TestAuthModes(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		f, bao := newFakeSecretBao(t, "bao-token")
		_ = f
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name:          "provnone",
			Endpoint:      up.srv.URL,
			Dev:           true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthNone},
			DefaultPolicy: defaultPolicy(),
			Grants:        localGrant(),
		})
		tok := e.mint("t1", "provnone", "ok")
		res := callProviderEventually(t, e, tok, "provnone_ok")
		if res.IsError || textOf(res) != "result of ok" {
			t.Fatalf("call = %+v", res)
		}
		requests, auth, headers := up.snapshot()
		if requests == 0 || len(auth) != 0 {
			t.Fatalf("none upstream saw %d requests, auth %v", requests, auth)
		}
		assertNoHeaderContains(t, headers, tok)
		for _, h := range headers {
			if got := h.Get("Authorization"); got != "" {
				t.Errorf("Authorization = %q, want none", got)
			}
			if got := h.Get(toolgw.HeaderAgentContext); got != "" {
				t.Errorf("Agent-Context = %q, want none", got)
			}
		}
	})

	t.Run("runtime_token", func(t *testing.T) {
		f, bao := newFakeSecretBao(t, "bao-token")
		_ = f
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name:          "provrt",
			Endpoint:      up.srv.URL,
			Dev:           true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthRuntimeToken},
			DefaultPolicy: defaultPolicy(),
			Grants:        localGrant(),
		})
		tok := e.mint("t1", "provrt", "ok")
		res := callProviderEventually(t, e, tok, "provrt_ok")
		if res.IsError || textOf(res) != "result of ok" {
			t.Fatalf("call = %+v", res)
		}
		requests, auth, _ := up.snapshot()
		if requests == 0 {
			t.Fatal("runtime_token upstream saw no requests")
		}
		for _, got := range auth {
			if got != "Bearer "+tok {
				t.Errorf("Authorization = %q, want forwarded runtime token", got)
			}
		}
		if len(auth) == 0 {
			t.Error("runtime token was not forwarded")
		}
	})

	t.Run("bearer", func(t *testing.T) {
		const bearerToken = "CANARY-BEARER-SECRET-6f4a" //nolint:gosec // a test canary, not a credential
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provbeareer", "token", bearerToken)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name:          "provbeareer",
			Endpoint:      up.srv.URL,
			Dev:           true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provbeareer#token"},
			DefaultPolicy: defaultPolicy(),
			Grants:        localGrant(),
		})
		tok := e.mint("t1", "provbeareer", "ok")
		res := callProviderEventually(t, e, tok, "provbeareer_ok")
		if res.IsError || textOf(res) != "result of ok" {
			t.Fatalf("call = %+v", res)
		}
		requests, auth, headers := up.snapshot()
		if requests == 0 || len(auth) == 0 {
			t.Fatalf("bearer upstream saw %d requests, auth %v", requests, auth)
		}
		for _, got := range auth {
			if got != "Bearer "+bearerToken {
				t.Errorf("Authorization = %q, want bearer secret", got)
			}
		}
		assertNoHeaderContains(t, headers, tok)
	})

	t.Run("mtls", func(t *testing.T) {
		pki := newTestPKI(t)
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provmtls", "cert_pem", pki.clientCertPEM)
		f.set("providers/provmtls", "key_pem", pki.clientKeyPEM)
		f.set("providers/provmtls", "ca_pem", pki.caPEM)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newTLSProvider(t, pki.serverTLS)
		e.putProvider(toolgw.Provider{
			Name:     "provmtls",
			Endpoint: up.srv.URL,
			Dev:      true,
			Auth: toolgw.Auth{
				Mode:          toolgw.AuthMTLS,
				ClientCertRef: "toolgw/providers/provmtls#cert_pem",
				ClientKeyRef:  "toolgw/providers/provmtls#key_pem",
				CARef:         "toolgw/providers/provmtls#ca_pem",
			},
			DefaultPolicy: defaultPolicy(),
			Grants:        localGrant(),
		})
		tok := e.mint("t1", "provmtls", "ok")
		res := callProviderEventually(t, e, tok, "provmtls_ok")
		if res.IsError || textOf(res) != "result of ok" {
			t.Fatalf("call = %+v", res)
		}
		count, auth, peerCNs := up.snapshot()
		if count == 0 {
			t.Fatal("mtls upstream saw no requests")
		}
		if len(auth) != 0 {
			t.Errorf("mtls upstream saw Authorization %v, want none", auth)
		}
		foundPeer := false
		for _, cn := range peerCNs {
			if cn == pki.clientCN {
				foundPeer = true
			}
		}
		if !foundPeer {
			t.Errorf("mtls upstream saw peer certs %v, want %s", peerCNs, pki.clientCN)
		}
	})

	t.Run("oauth_client_credentials", func(t *testing.T) {
		const accessToken = "CANARY-OAUTH-ACCESS-b19c"  //nolint:gosec // a test canary, not a credential
		const clientSecret = "CANARY-OAUTH-SECRET-7d2e" //nolint:gosec // a test canary, not a credential
		var mu sync.Mutex
		var forms []map[string]string
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			form := map[string]string{}
			for k := range r.PostForm {
				form[k] = r.PostForm.Get(k)
			}
			mu.Lock()
			forms = append(forms, form)
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": accessToken,
				"token_type":   "Bearer",
				"expires_in":   3600,
			})
		}))
		t.Cleanup(tokenSrv.Close)
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provoauth", "client_secret", clientSecret)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name:     "provoauth",
			Endpoint: up.srv.URL,
			Dev:      true,
			Auth: toolgw.Auth{
				Mode:            toolgw.AuthOAuthClientCredentials,
				TokenURL:        tokenSrv.URL,
				ClientID:        "client-1",
				ClientSecretRef: "toolgw/providers/provoauth#client_secret",
				Scopes:          []string{"read", "write"},
			},
			DefaultPolicy: defaultPolicy(),
			Grants:        localGrant(),
		})
		tok := e.mint("t1", "provoauth", "ok")
		res := callProviderEventually(t, e, tok, "provoauth_ok")
		if res.IsError || textOf(res) != "result of ok" {
			t.Fatalf("call = %+v", res)
		}
		mu.Lock()
		gotForms := append([]map[string]string(nil), forms...)
		mu.Unlock()
		if len(gotForms) != 1 {
			t.Fatalf("token endpoint saw %d requests, want 1", len(gotForms))
		}
		form := gotForms[0]
		if form["grant_type"] != "client_credentials" || form["client_id"] != "client-1" ||
			form["client_secret"] != clientSecret || form["scope"] != "read write" {
			t.Errorf("token request form = %v", form)
		}
		requests, auth, headers := up.snapshot()
		if requests == 0 || len(auth) == 0 {
			t.Fatalf("oauth upstream saw %d requests, auth %v", requests, auth)
		}
		for _, got := range auth {
			if got != "Bearer "+accessToken {
				t.Errorf("Authorization = %q, want oauth access token", got)
			}
		}
		assertNoHeaderContains(t, headers, tok)
	})

	t.Run("oauth_client_credentials_private_key_jwt", func(t *testing.T) {
		const accessToken = "CANARY-OAUTH-JWT-ACCESS-4a8f" //nolint:gosec // a test canary, not a credential
		pki := newTestPKI(t)
		var mu sync.Mutex
		var form map[string]string
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if err := r.ParseForm(); err != nil {
				http.Error(w, "bad form", http.StatusBadRequest)
				return
			}
			got := map[string]string{}
			for k := range r.PostForm {
				got[k] = r.PostForm.Get(k)
			}
			mu.Lock()
			form = got
			mu.Unlock()
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": accessToken, "token_type": "Bearer", "expires_in": 3600,
			})
		}))
		t.Cleanup(tokenSrv.Close)
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provjwt", "key_pem", pki.clientKeyPEM)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provjwt", Endpoint: up.srv.URL, Dev: true,
			Auth: toolgw.Auth{
				Mode:         toolgw.AuthOAuthClientCredentials,
				TokenURL:     tokenSrv.URL,
				ClientID:     "client-jwt",
				ClientKeyRef: "toolgw/providers/provjwt#key_pem",
			},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provjwt", "ok")
		res := callProviderEventually(t, e, tok, "provjwt_ok")
		if res.IsError || textOf(res) != "result of ok" {
			t.Fatalf("call = %+v", res)
		}
		mu.Lock()
		got := form
		mu.Unlock()
		if got["grant_type"] != "client_credentials" || got["client_id"] != "client-jwt" ||
			got["client_assertion_type"] != "urn:ietf:params:oauth:client-assertion-type:jwt-bearer" ||
			got["client_secret"] != "" || got["client_assertion"] == "" {
			t.Fatalf("token request form = %v", got)
		}
		parts := strings.Split(got["client_assertion"], ".")
		if len(parts) != 3 {
			t.Fatalf("client_assertion is not a compact JWT")
		}
		payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
		if err != nil {
			t.Fatal(err)
		}
		var claims map[string]any
		if err := json.Unmarshal(payloadBytes, &claims); err != nil {
			t.Fatal(err)
		}
		if claims["iss"] != "client-jwt" || claims["sub"] != "client-jwt" ||
			claims["aud"] != tokenSrv.URL || claims["jti"] == "" {
			t.Errorf("client_assertion claims = %v", claims)
		}
		requests, auth, headers := up.snapshot()
		if requests == 0 || len(auth) == 0 {
			t.Fatalf("jwt oauth upstream saw %d requests, auth %v", requests, auth)
		}
		for _, v := range auth {
			if v != "Bearer "+accessToken {
				t.Errorf("Authorization = %q, want oauth access token", v)
			}
		}
		assertNoHeaderContains(t, headers, tok)
	})

	t.Run("person", func(t *testing.T) {
		f, bao := newFakeSecretBao(t, "bao-token")
		_ = f
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name:          "provperson",
			Endpoint:      up.srv.URL,
			Dev:           true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthPerson},
			DefaultPolicy: defaultPolicy(),
			Grants:        localGrant(),
		})
		tok := e.mint("t1", "provperson", "ok")
		var res *mcp.CallToolResult
		eventually(t, "person refusal", func() bool {
			var err error
			res, err = e.call(tok, "provperson_ok", map[string]any{}, nil)
			return err == nil && res != nil && res.IsError
		})
		if got := textOf(res); got != "tool credential unavailable" {
			t.Errorf("person result = %q, want generic unavailable", got)
		}
		requests, auth, headers := up.snapshot()
		if requests != 0 || len(auth) != 0 || len(headers) != 0 {
			t.Fatalf("person upstream saw %d requests, auth %v", requests, auth)
		}
	})
}

// TestTokenNeverForwardedToOtherModes (TGW-6): the runtime's tool token reaches
// only a runtime_token provider whose name equals its aud. Every other mode
// sends its own credential, or nothing, and never sees the runtime token.
func TestTokenNeverForwardedToOtherModes(t *testing.T) {
	t.Run("none", func(t *testing.T) {
		_, bao := newFakeSecretBao(t, "bao-token")
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provnone", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthNone},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provnone", "ok")
		res := callProviderEventually(t, e, tok, "provnone_ok")
		if res.IsError {
			t.Fatalf("call = %+v", res)
		}
		_, _, headers := up.snapshot()
		assertNoHeaderContains(t, headers, tok)
	})

	t.Run("bearer", func(t *testing.T) {
		const secret = "CANARY-BEARER-TOKEN-4b1e"
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provbr", "token", secret)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provbr", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provbr#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provbr", "ok")
		res := callProviderEventually(t, e, tok, "provbr_ok")
		if res.IsError {
			t.Fatalf("call = %+v", res)
		}
		_, auth, headers := up.snapshot()
		assertNoHeaderContains(t, headers, tok)
		if len(auth) == 0 {
			t.Fatal("bearer call sent no Authorization")
		}
		for _, got := range auth {
			if got != "Bearer "+secret {
				t.Errorf("Authorization = %q, want bearer secret", got)
			}
		}
	})

	t.Run("oauth_client_credentials", func(t *testing.T) {
		const accessToken = "CANARY-OAUTH-TOKEN-9c3a" //nolint:gosec // a test canary, not a credential
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": accessToken, "token_type": "Bearer", "expires_in": 3600,
			})
		}))
		t.Cleanup(tokenSrv.Close)
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provo", "client_secret", "CANARY-CLIENT-SECRET-2a7f")
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provo", Endpoint: up.srv.URL, Dev: true,
			Auth: toolgw.Auth{
				Mode:            toolgw.AuthOAuthClientCredentials,
				TokenURL:        tokenSrv.URL,
				ClientID:        "client",
				ClientSecretRef: "toolgw/providers/provo#client_secret",
			},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provo", "ok")
		res := callProviderEventually(t, e, tok, "provo_ok")
		if res.IsError {
			t.Fatalf("call = %+v", res)
		}
		_, auth, headers := up.snapshot()
		assertNoHeaderContains(t, headers, tok)
		for _, got := range auth {
			if got != "Bearer "+accessToken {
				t.Errorf("Authorization = %q, want oauth access token", got)
			}
		}
	})

	t.Run("mtls", func(t *testing.T) {
		pki := newTestPKI(t)
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provmtls2", "cert_pem", pki.clientCertPEM)
		f.set("providers/provmtls2", "key_pem", pki.clientKeyPEM)
		f.set("providers/provmtls2", "ca_pem", pki.caPEM)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newTLSProvider(t, pki.serverTLS)
		e.putProvider(toolgw.Provider{
			Name: "provmtls2", Endpoint: up.srv.URL, Dev: true,
			Auth: toolgw.Auth{
				Mode:          toolgw.AuthMTLS,
				ClientCertRef: "toolgw/providers/provmtls2#cert_pem",
				ClientKeyRef:  "toolgw/providers/provmtls2#key_pem",
				CARef:         "toolgw/providers/provmtls2#ca_pem",
			},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provmtls2", "ok")
		res := callProviderEventually(t, e, tok, "provmtls2_ok")
		if res.IsError {
			t.Fatalf("call = %+v", res)
		}
		_, auth, _ := up.snapshot()
		if len(auth) != 0 {
			t.Errorf("mtls upstream saw Authorization %v, want none", auth)
		}
	})

	t.Run("person", func(t *testing.T) {
		_, bao := newFakeSecretBao(t, "bao-token")
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provpn", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthPerson},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provpn", "ok")
		var res *mcp.CallToolResult
		eventually(t, "person refusal", func() bool {
			var err error
			res, err = e.call(tok, "provpn_ok", map[string]any{}, nil)
			return err == nil && res != nil && res.IsError
		})
		if strings.Contains(textOf(res), tok) {
			t.Fatal("refusal leaked the runtime token")
		}
		requests, _, _ := up.snapshot()
		if requests != 0 {
			t.Fatalf("person upstream saw %d requests", requests)
		}
	})
}

// TestOAuthTokenCachedAndRefreshed proves a client-credentials access token is
// reused across calls, and a fresh one is fetched before the cached one expires.
func TestOAuthTokenCachedAndRefreshed(t *testing.T) {
	clock := newTestClock(time.Unix(1_700_000_000, 0))
	var mu sync.Mutex
	issued := 0
	tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		issued++
		n := issued
		mu.Unlock()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"access_token": fmt.Sprintf("access-token-%d", n),
			"token_type":   "Bearer",
			"expires_in":   3600,
		})
	}))
	t.Cleanup(tokenSrv.Close)
	tokenCalls := func() int {
		mu.Lock()
		defer mu.Unlock()
		return issued
	}

	f, bao := newFakeSecretBao(t, "bao-token")
	f.set("providers/provot", "client_secret", "client-secret-1")
	e := newEnv(t, envOpts{
		allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token", now: clock.Now,
	})
	up := newFakeProvider(t, "ok")
	e.putProvider(toolgw.Provider{
		Name: "provot", Endpoint: up.srv.URL, Dev: true,
		Auth: toolgw.Auth{
			Mode:            toolgw.AuthOAuthClientCredentials,
			TokenURL:        tokenSrv.URL,
			ClientID:        "client",
			ClientSecretRef: "toolgw/providers/provot#client_secret",
		},
		DefaultPolicy: defaultPolicy(), Grants: localGrant(),
	})
	tok := e.mint("t1", "provot", "ok")

	for i := 0; i < 2; i++ {
		res := callProviderEventually(t, e, tok, "provot_ok")
		if res.IsError {
			t.Fatalf("call %d = %+v", i, res)
		}
	}
	if got := tokenCalls(); got != 1 {
		t.Fatalf("token endpoint calls after two calls = %d, want 1 (cached)", got)
	}
	_, auth, _ := up.snapshot()
	for _, got := range auth {
		if got != "Bearer access-token-1" {
			t.Errorf("Authorization = %q, want access-token-1", got)
		}
	}

	// Before the refresh margin the cached token is still used.
	clock.advance(3500 * time.Second)
	if res := callProviderEventually(t, e, tok, "provot_ok"); res.IsError {
		t.Fatalf("call before refresh margin = %+v", res)
	}
	if got := tokenCalls(); got != 1 {
		t.Fatalf("token endpoint calls before refresh margin = %d, want 1", got)
	}

	// Inside the margin (t=3550s, expiry at 3600s, 60s skew) it refreshes.
	clock.advance(50 * time.Second)
	if res := callProviderEventually(t, e, tok, "provot_ok"); res.IsError {
		t.Fatalf("call after refresh margin = %+v", res)
	}
	if got := tokenCalls(); got != 2 {
		t.Fatalf("token endpoint calls after refresh margin = %d, want 2", got)
	}
	_, auth, _ = up.snapshot()
	if len(auth) == 0 || auth[len(auth)-1] != "Bearer access-token-2" {
		t.Fatalf("last Authorization = %v, want refreshed access-token-2", auth)
	}
}

// TestSecretUnreadableFailsClosed: an unconfigured, denied, erroring or
// missing secret fails the call with a generic error and never reaches the
// upstream. A failed refresh of a cached secret also fails closed.
func TestSecretUnreadableFailsClosed(t *testing.T) {
	expectUnavailable := func(t *testing.T, e *env, up *fakeProvider, provider string, forbidden ...string) {
		t.Helper()
		tok := e.mint("t1", provider, "ok")
		var res *mcp.CallToolResult
		var callErr error
		eventually(t, "fail-closed call", func() bool {
			res, callErr = e.call(tok, provider+"_ok", map[string]any{}, nil)
			return callErr == nil && res != nil
		})
		if callErr != nil {
			t.Fatalf("call error: %v", callErr)
		}
		if !res.IsError {
			t.Fatalf("call succeeded without a credential: %+v", res)
		}
		text := textOf(res)
		if text != "tool credential unavailable" {
			t.Errorf("result = %q, want generic unavailable", text)
		}
		for _, s := range forbidden {
			if s != "" && strings.Contains(text, s) {
				t.Errorf("result leaked %q: %q", s, text)
			}
		}
		requests, auth, headers := up.snapshot()
		if requests != 0 || len(auth) != 0 || len(headers) != 0 {
			t.Fatalf("unavailable provider reached upstream: %d requests, auth %v", requests, auth)
		}
		if got := e.list(e.mint("t1", "toolgw", "tools/list")); got[provider+"_ok"] != nil {
			t.Errorf("provider with unavailable credential was listed")
		}
	}

	t.Run("no OpenBao configured", func(t *testing.T) {
		e := newEnv(t, envOpts{allowLocal: true})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provnb", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provnb#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		expectUnavailable(t, e, up, "provnb", "toolgw/providers/provnb")
	})

	t.Run("OpenBao read error", func(t *testing.T) {
		const roleToken = "CANARY-BAO-ROLE-TOKEN-7e1c" //nolint:gosec // a test canary, not a credential
		const bodyCanary = "CANARY-BAO-BODY-91f3"
		f, bao := newFakeSecretBao(t, roleToken)
		f.set("providers/proverr", "token", "unused")
		f.setFail(true, http.StatusInternalServerError, bodyCanary)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: roleToken})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "proverr", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/proverr#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		expectUnavailable(t, e, up, "proverr", bodyCanary, roleToken, bao.URL)
	})

	t.Run("secret missing field", func(t *testing.T) {
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provmiss", "other", "not-the-field")
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token"})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provmiss", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provmiss#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		expectUnavailable(t, e, up, "provmiss", "not-the-field")
	})

	t.Run("refresh failure after cache", func(t *testing.T) {
		const canary = "CANARY-STALE-TOKEN-5c2a"
		f, bao := newFakeSecretBao(t, "bao-token")
		f.set("providers/provstale", "token", canary)
		clock := newTestClock(time.Unix(1_700_000_000, 0))
		e := newEnv(t, envOpts{
			allowLocal: true, openBaoAddress: bao.URL, openBaoToken: "bao-token", now: clock.Now,
		})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provstale", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provstale#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provstale", "ok")
		if res := callProviderEventually(t, e, tok, "provstale_ok"); res.IsError {
			t.Fatalf("first call = %+v", res)
		}
		calls := f.callCount()
		if res := callProviderEventually(t, e, tok, "provstale_ok"); res.IsError {
			t.Fatalf("second call with cached secret = %+v", res)
		}
		if got := f.callCount(); got != calls {
			t.Fatalf("OpenBao reads on a cached secret = %d, want %d", got, calls)
		}
		before, _, _ := up.snapshot()
		f.setFail(true, http.StatusForbidden, "CANARY-BAO-BODY-2f7b")
		clock.advance(6 * time.Minute)
		var res *mcp.CallToolResult
		var callErr error
		eventually(t, "stale secret refused", func() bool {
			res, callErr = e.call(tok, "provstale_ok", map[string]any{}, nil)
			return callErr == nil && res != nil
		})
		if callErr != nil || !res.IsError || textOf(res) != "tool credential unavailable" {
			t.Fatalf("stale call = (%+v, %v)", res, callErr)
		}
		after, _, _ := up.snapshot()
		if after != before {
			t.Fatalf("stale provider reached upstream: %d requests, want %d", after, before)
		}
	})
}

// TestNoSecretAnywhere runs a full call through every auth mode with canary
// secrets and asserts none appears in a log line, metric label, error string or
// model-visible result.
func TestNoSecretAnywhere(t *testing.T) {
	previousLogger := slog.Default()
	var logs bytes.Buffer
	slog.SetDefault(slog.New(slog.NewJSONHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previousLogger) })
	collectMetrics, restoreMetrics := telemetry.InstallTestMetricReader()
	t.Cleanup(restoreMetrics)

	var allCanaries []string
	seen := func(c string) string {
		if c != "" {
			allCanaries = append(allCanaries, c)
		}
		return c
	}
	check := func(t *testing.T, where, s string, canaries ...string) {
		t.Helper()
		for _, c := range canaries {
			if c != "" && strings.Contains(s, c) {
				t.Errorf("%s leaked canary: %q", where, c)
			}
		}
	}
	checkResult := func(t *testing.T, res *mcp.CallToolResult, err error, env *env, provider string, canaries ...string) {
		t.Helper()
		text := textOf(res)
		check(t, "result", text, canaries...)
		if err != nil {
			check(t, "error", err.Error(), canaries...)
		}
		listed := fmt.Sprintf("%+v", env.list(env.mint("t1", "toolgw", "tools/list")))
		check(t, "list", listed, canaries...)
		_ = provider
	}

	t.Run("bearer", func(t *testing.T) {
		const role = "CANARY-BAO-ROLE-0a1b"
		const secret = "CANARY-BEARER-SECRET-2c3d" //nolint:gosec // a test canary, not a credential
		f, bao := newFakeSecretBao(t, role)
		f.set("providers/provnb", "token", secret)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: role})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provnb", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provnb#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("CANARY-TENANT-4e5f", "provnb", "ok")
		var res *mcp.CallToolResult
		var err error
		eventually(t, "bearer call", func() bool {
			res, err = e.call(tok, "provnb_ok", map[string]any{"q": "CANARY-ARG-6a7b"}, nil)
			return err == nil && res != nil && !res.IsError
		})
		checkResult(t, res, err, e, "provnb", seen(role), seen(secret), tok, "CANARY-ARG-6a7b")
	})

	t.Run("mtls", func(t *testing.T) {
		const role = "CANARY-BAO-ROLE-8c9d"
		pki := newTestPKI(t)
		f, bao := newFakeSecretBao(t, role)
		f.set("providers/provmtls3", "cert_pem", pki.clientCertPEM)
		f.set("providers/provmtls3", "key_pem", pki.clientKeyPEM)
		f.set("providers/provmtls3", "ca_pem", pki.caPEM)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: role})
		up := newTLSProvider(t, pki.serverTLS)
		e.putProvider(toolgw.Provider{
			Name: "provmtls3", Endpoint: up.srv.URL, Dev: true,
			Auth: toolgw.Auth{
				Mode:          toolgw.AuthMTLS,
				ClientCertRef: "toolgw/providers/provmtls3#cert_pem",
				ClientKeyRef:  "toolgw/providers/provmtls3#key_pem",
				CARef:         "toolgw/providers/provmtls3#ca_pem",
			},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provmtls3", "ok")
		res := callProviderEventually(t, e, tok, "provmtls3_ok")
		if res.IsError {
			t.Fatalf("mtls call = %+v", res)
		}
		checkResult(t, res, nil, e, "provmtls3", seen(role), tok, pki.clientKeyPEM, "BEGIN EC PRIVATE KEY")
	})

	t.Run("oauth", func(t *testing.T) {
		const role = "CANARY-BAO-ROLE-1e2f"
		const clientSecret = "CANARY-CLIENT-SECRET-3a4b" //nolint:gosec // a test canary, not a credential
		const accessToken = "CANARY-ACCESS-TOKEN-5c6d"
		tokenSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"access_token": accessToken, "token_type": "Bearer", "expires_in": 3600,
			})
		}))
		t.Cleanup(tokenSrv.Close)
		f, bao := newFakeSecretBao(t, role)
		f.set("providers/provnoauth", "client_secret", clientSecret)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: role})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provnoauth", Endpoint: up.srv.URL, Dev: true,
			Auth: toolgw.Auth{
				Mode:            toolgw.AuthOAuthClientCredentials,
				TokenURL:        tokenSrv.URL,
				ClientID:        "client",
				ClientSecretRef: "toolgw/providers/provnoauth#client_secret",
			},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provnoauth", "ok")
		res := callProviderEventually(t, e, tok, "provnoauth_ok")
		if res.IsError {
			t.Fatalf("oauth call = %+v", res)
		}
		checkResult(t, res, nil, e, "provnoauth", seen(role), seen(clientSecret), seen(accessToken), tok)
	})

	t.Run("unreadable error body", func(t *testing.T) {
		const role = "CANARY-BAO-ROLE-7e8f"
		const body = "CANARY-BAO-ERROR-BODY-9a0b"
		f, bao := newFakeSecretBao(t, role)
		f.set("providers/provnerr", "token", "unused")
		f.setFail(true, http.StatusInternalServerError, body)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: role})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provnerr", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/providers/provnerr#token"},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provnerr", "ok")
		var res *mcp.CallToolResult
		var err error
		eventually(t, "error body refusal", func() bool {
			res, err = e.call(tok, "provnerr_ok", map[string]any{}, nil)
			return err == nil && res != nil
		})
		if !res.IsError {
			t.Fatalf("call with unreadable secret succeeded: %+v", res)
		}
		checkResult(t, res, err, e, "provnerr", seen(role), seen(body), bao.URL, tok)
	})

	t.Run("person", func(t *testing.T) {
		const role = "CANARY-BAO-ROLE-2b3c"
		_, bao := newFakeSecretBao(t, role)
		e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: bao.URL, openBaoToken: role})
		up := newFakeProvider(t, "ok")
		e.putProvider(toolgw.Provider{
			Name: "provnperson", Endpoint: up.srv.URL, Dev: true,
			Auth:          toolgw.Auth{Mode: toolgw.AuthPerson},
			DefaultPolicy: defaultPolicy(), Grants: localGrant(),
		})
		tok := e.mint("t1", "provnperson", "ok")
		var res *mcp.CallToolResult
		var err error
		eventually(t, "person refusal", func() bool {
			res, err = e.call(tok, "provnperson_ok", map[string]any{}, nil)
			return err == nil && res != nil && res.IsError
		})
		checkResult(t, res, err, e, "provnperson", seen(role), tok)
	})

	check(t, "logs", logs.String(), allCanaries...)
	var metrics string
	for _, point := range collectMetrics() {
		metrics += fmt.Sprintf("%s %v\n", point.Name, point.Labels)
	}
	check(t, "metrics", metrics, allCanaries...)
}
