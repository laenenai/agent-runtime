package callerauth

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
func TestLoadRegistryFromBaoUsesKubernetesAuth(t *testing.T) {
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/kubernetes-pn55/login" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": "CALLERAUTH-CLIENT-TOKEN", "lease_duration": 3600},
			})
			return
		}
		gotToken = r.Header.Get("X-Vault-Token")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]string{"registry": `{"callers":{}}`}},
		})
	}))
	t.Cleanup(srv.Close)
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("CALLERAUTH-JWT-CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvRegistryFile, "")
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("OPENBAO_TOKEN", "")
	t.Setenv("OPENBAO_AUTH", "kubernetes")
	t.Setenv("OPENBAO_K8S_MOUNT", "kubernetes-pn55")
	t.Setenv("OPENBAO_K8S_ROLE", "ar-runtime")
	t.Setenv("OPENBAO_K8S_JWT_FILE", jwtFile)
	t.Setenv(EnvRegistryBao, "secret/data/caller-registry")

	registry, err := LoadRegistryFromEnv(context.Background())
	if err != nil || registry == nil || !registry.Empty() {
		t.Fatalf("LoadRegistryFromEnv = (%v, %v)", registry, err)
	}
	if gotToken != "CALLERAUTH-CLIENT-TOKEN" {
		t.Fatal("the registry read did not use the Kubernetes-issued token")
	}
}
