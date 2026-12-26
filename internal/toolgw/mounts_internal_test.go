package toolgw

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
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
