package toolgw

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

const openBaoProxyChild = "TOOLGW_OPENBAO_PROXY_CHILD"

// TestOpenBaoTransportIgnoresProxyEnv (review: the one shared OpenBao
// transport must never use HTTP(S)_PROXY, the Kubernetes login client
// included, with no toolgw-only special case). net/http reads those
// variables once per process, so the clients run in a fresh child process
// with both set to a recording server; nothing of theirs may reach it.
// Every OpenBao address is a non-loopback name, because net/http never
// proxies loopback, and .invalid never resolves, so the login and each data
// read are genuinely attempted and fail without a server. The child also
// sends one canary through http.DefaultClient, which must reach the
// recorder, so the test cannot pass because the variables were ignored
// altogether.
func TestOpenBaoTransportIgnoresProxyEnv(t *testing.T) {
	if os.Getenv(openBaoProxyChild) == "1" {
		openBaoProxyChildRun(t)
		return
	}
	if testing.Short() {
		t.Skip("re-executes the test binary")
	}
	var mu sync.Mutex
	var seen []string
	recorder := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seen = append(seen, r.Method+" "+r.Host)
		mu.Unlock()
		_, _ = io.WriteString(w, "recorded")
	}))
	t.Cleanup(recorder.Close)

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, os.Args[0], "-test.run=^TestOpenBaoTransportIgnoresProxyEnv$", "-test.count=1", "-test.v") //nolint:gosec // re-executes this test binary
	env := []string{openBaoProxyChild + "=1"}
	for _, kv := range os.Environ() {
		name, _, _ := strings.Cut(kv, "=")
		if strings.EqualFold(name, "HTTP_PROXY") || strings.EqualFold(name, "HTTPS_PROXY") || strings.EqualFold(name, "NO_PROXY") {
			continue
		}
		env = append(env, kv)
	}
	env = append(env, "HTTP_PROXY="+recorder.URL, "HTTPS_PROXY="+recorder.URL)
	cmd.Env = env
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("child: %v\n%s", err, out)
	}
	mu.Lock()
	defer mu.Unlock()
	canary := 0
	for _, s := range seen {
		if strings.Contains(s, "canary.invalid") {
			canary++
			continue
		}
		t.Errorf("an OpenBao client went through the environment's proxy: %s", s)
	}
	if canary != 1 {
		t.Fatalf("the canary reached the recorder %d times, want 1: the child did not see the proxy variables\n%s", canary, out)
	}
}

// openBaoProxyChildRun runs in the child: one Kubernetes login and one data
// read through every OpenBao client. Each attempt must leave the process
// directly, not through the environment's proxy.
func openBaoProxyChildRun(t *testing.T) {
	t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
	t.Setenv("OPENBAO_CACERT", "")
	t.Setenv("RUNTIME_ENV", "")
	t.Setenv("OPENBAO_AUTH", "token")
	t.Setenv("OPENBAO_TOKEN", "proxy-env-static-token")
	t.Setenv("BAO_ADDR", "")
	t.Setenv("BAO_TOKEN", "")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	// The Kubernetes login client baoauth builds for every k8s-configured
	// consumer: the login itself must not go through the environment's proxy.
	jwtFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(jwtFile, []byte("PROXY-LOGIN-JWT"), 0o600); err != nil {
		t.Fatal(err)
	}
	loginSource, err := baoauth.NewTokenSource(baoauth.Config{
		Address: "https://openbao.invalid:8200", Auth: "kubernetes",
		K8SMount: "kubernetes", K8SRole: "ar-runtime", K8SJWTFile: jwtFile,
	})
	if err != nil {
		t.Fatalf("NewTokenSource: %v", err)
	}
	if _, err := loginSource.Token(ctx); err == nil {
		t.Error("the Kubernetes login succeeded against an unresolvable OpenBao")
	}

	resolver, err := modelkeys.New(modelkeys.Config{
		Address: "http://openbao.invalid:8200", Token: "modelkeys-token",
	})
	if err != nil {
		t.Fatalf("modelkeys.New: %v", err)
	}
	if _, err := resolver.ModelKey(ctx, "model-keys/proxy"); err == nil {
		t.Error("the modelkeys read succeeded against an unresolvable OpenBao")
	}

	// The natsx transit/keyring client. Its address must be https because the
	// adapter refuses plain http to a non-loopback host. RotateKEK is the one
	// KeyManager operation that needs no key material, so it is the transit
	// request the child can make.
	t.Setenv("OPENBAO_ADDR", "https://openbao.invalid:8200")
	keys, err := natsx.KeyManagerFromEnv(ctx)
	if err != nil {
		t.Fatalf("KeyManagerFromEnv: %v", err)
	}
	if _, err := keys.RotateKEK(ctx, "demo"); err == nil {
		t.Error("the transit keyring request succeeded against an unresolvable OpenBao")
	}

	t.Setenv("BAO_ADDR", "http://openbao.invalid:8200")
	t.Setenv(toolauth.EnvKeyFile, "")
	t.Setenv(toolauth.EnvBaoPath, "secret/data/tool-signing")
	if _, err := toolauth.LoadSignerFromEnv(ctx); err == nil {
		t.Error("the toolauth read succeeded against an unresolvable OpenBao")
	}

	t.Setenv(callerauth.EnvSigningKeyFile, "")
	t.Setenv(callerauth.EnvSigningKeyBao, "secret/data/caller-signing")
	if _, err := callerauth.LoadSignerFromEnv(ctx, callerauth.RoleBridge); err == nil {
		t.Error("the callerauth read succeeded against an unresolvable OpenBao")
	}

	secrets, err := newSecretCache(secretCacheConfig{
		Address: "http://openbao.invalid:8200", Token: "toolgw-token",
	}, time.Now)
	if err != nil {
		t.Fatalf("newSecretCache: %v", err)
	}
	if _, err := secrets.get(ctx, "toolgw/providers/proxy#token"); err == nil {
		t.Error("the toolgw provider-secret read succeeded against an unresolvable OpenBao")
	}

	cReq, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://canary.invalid/", nil)
	if err != nil {
		t.Fatal(err)
	}
	cRes, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatalf("canary through the environment's proxy: %v", err)
	}
	_ = cRes.Body.Close()
}
