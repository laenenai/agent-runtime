package natsx

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

//nolint:gosec // the client token is a routing canary, not a credential
func TestMountNamesConfigurable(t *testing.T) {
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("NATSX-JWT-CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	var gotPath, gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/kubernetes-pn55/login" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": "NATSX-CLIENT-TOKEN", "lease_duration": 3600},
			})
			return
		}
		gotToken = r.Header.Get("X-Vault-Token")
		if r.Method == http.MethodPost {
			gotPath = r.URL.Path
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"latest_version": 2}})
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"errors": []string{"key not found"}})
	}))
	t.Cleanup(srv.Close)
	t.Setenv("OPENBAO_ADDR", srv.URL)
	t.Setenv("OPENBAO_TOKEN", "")
	t.Setenv("OPENBAO_AUTH", "kubernetes")
	t.Setenv("OPENBAO_K8S_MOUNT", "kubernetes-pn55")
	t.Setenv("OPENBAO_K8S_ROLE", "ar-runtime")
	t.Setenv("OPENBAO_K8S_JWT_FILE", jwtFile)
	t.Setenv("OPENBAO_TRANSIT_MOUNT", "ar-transit")

	km, err := KeyManagerFromEnv(context.Background())
	if err != nil {
		t.Fatalf("KeyManagerFromEnv: %v", err)
	}
	if closer, ok := km.(interface{ Close() error }); ok {
		t.Cleanup(func() { _ = closer.Close() })
	}
	version, err := km.RotateKEK(context.Background(), "demo")
	if err != nil || version != 2 {
		t.Fatalf("RotateKEK = (%d, %v)", version, err)
	}
	if gotPath != "/v1/ar-transit/keys/kek-demo/rotate" {
		t.Fatalf("transit path = %q", gotPath)
	}
	if gotToken != "NATSX-CLIENT-TOKEN" {
		t.Fatalf("transit request did not use the Kubernetes-issued token")
	}
}
