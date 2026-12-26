package toolgw

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"
)

func TestMountNamesConfigurable(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]string{"token": "configured-provider-token"}},
		})
	}))
	t.Cleanup(srv.Close)
	cache, err := newSecretCache(secretCacheConfig{
		Address: srv.URL, Token: "toolgw-token", Mount: "ar-toolgw", Client: srv.Client(),
	}, time.Now)
	if err != nil {
		t.Fatalf("newSecretCache: %v", err)
	}
	value, err := cache.get(context.Background(), "toolgw/providers/github#token")
	if err != nil || value != "configured-provider-token" {
		t.Fatalf("get = (%q, %v)", value, err)
	}
	if gotPath != "/v1/ar-toolgw/data/providers/github" {
		t.Fatalf("OpenBao path = %q, want configured ar-toolgw mount", gotPath)
	}
}

func TestOpenBaoIgnoresProxyEnvironment(t *testing.T) {
	t.Setenv("OPENBAO_CACERT", "")
	t.Setenv("HTTP_PROXY", "http://proxy.invalid:9999")
	cache, err := newSecretCache(secretCacheConfig{Address: "http://openbao.invalid:8200", Token: "toolgw-token"}, time.Now)
	if err != nil {
		t.Fatalf("newSecretCache: %v", err)
	}
	transport, ok := cache.client.Transport.(*http.Transport)
	if !ok {
		t.Fatalf("OpenBao transport type = %T, want *http.Transport", cache.client.Transport)
	}
	if transport.Proxy == nil {
		return
	}
	req := &http.Request{URL: &url.URL{Scheme: "http", Host: "openbao.invalid:8200", Path: "/v1/toolgw/data/providers/test"}}
	proxy, err := transport.Proxy(req)
	if err != nil {
		t.Fatalf("select proxy: %v", err)
	}
	if proxy != nil {
		t.Fatalf("OpenBao transport selected environment proxy")
	}
}

func TestDefaultsUnchanged(t *testing.T) {
	var gotPath string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPath = r.URL.Path
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]string{"token": "default-provider-token"}},
		})
	}))
	t.Cleanup(srv.Close)
	cache, err := newSecretCache(secretCacheConfig{Address: srv.URL, Token: "toolgw-token", Client: srv.Client()}, time.Now)
	if err != nil {
		t.Fatalf("newSecretCache: %v", err)
	}
	if _, err := cache.get(context.Background(), "toolgw/providers/github#token"); err != nil {
		t.Fatalf("get: %v", err)
	}
	if gotPath != "/v1/toolgw/data/providers/github" {
		t.Fatalf("default OpenBao path = %q", gotPath)
	}
}
