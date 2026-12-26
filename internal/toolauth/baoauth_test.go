package toolauth

import (
	"context"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestLoadSignerFromBaoUsesKubernetesAuth(t *testing.T) {
	_, priv := newKey(t)
	der, err := x509.MarshalPKCS8PrivateKey(priv)
	if err != nil {
		t.Fatal(err)
	}
	pemKey := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	var gotToken string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/v1/auth/kubernetes-pn55/login" {
			_ = json.NewEncoder(w).Encode(map[string]any{
				"auth": map[string]any{"client_token": "TOOLAUTH-CLIENT-TOKEN", "lease_duration": 3600},
			})
			return
		}
		gotToken = r.Header.Get("X-Vault-Token")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{"data": map[string]any{"current": pemKey, "current_kid": "bao-kid"}},
		})
	}))
	t.Cleanup(srv.Close)
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("TOOLAUTH-JWT-CANARY"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv(EnvKeyFile, "")
	t.Setenv("BAO_ADDR", srv.URL)
	t.Setenv("BAO_TOKEN", "")
	t.Setenv("OPENBAO_TOKEN", "")
	t.Setenv("OPENBAO_AUTH", "kubernetes")
	t.Setenv("OPENBAO_K8S_MOUNT", "kubernetes-pn55")
	t.Setenv("OPENBAO_K8S_ROLE", "ar-runtime")
	t.Setenv("OPENBAO_K8S_JWT_FILE", jwtFile)
	t.Setenv(EnvBaoPath, "secret/data/tool-signing")

	signer, err := LoadSignerFromEnv(context.Background())
	if err != nil || signer == nil {
		t.Fatalf("LoadSignerFromEnv = (%v, %v)", signer, err)
	}
	if gotToken != "TOOLAUTH-CLIENT-TOKEN" {
		t.Fatal("the key read did not use the Kubernetes-issued token")
	}
}
