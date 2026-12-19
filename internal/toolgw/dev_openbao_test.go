package toolgw_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/toolgw"
)

// devBao is the dev OpenBao from deploy/dev/compose.yaml, used directly by
// tests that need the real KV v2 API and ACL enforcement. It follows the
// modelkeys tests: OPENBAO_ADDR / OPENBAO_TOKEN with the dev defaults, and the
// test skips when the server is not reachable.
type devBao struct {
	t      *testing.T
	addr   string
	root   string
	client *http.Client
	ctx    context.Context
}

func newDevBao(t *testing.T) *devBao {
	t.Helper()
	if testing.Short() {
		t.Skip("toolgw: skipping dev OpenBao test in -short mode")
	}
	addr := os.Getenv("OPENBAO_ADDR")
	if addr == "" {
		addr = "http://127.0.0.1:18210"
	}
	root := os.Getenv("OPENBAO_TOKEN")
	if root == "" {
		root = "dev-root-token"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	client := &http.Client{Timeout: 5 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, addr+"/v1/sys/health", nil) //nolint:gosec // dev OpenBao address from the test environment
	if err != nil {
		t.Fatalf("build OpenBao health request: %v", err)
	}
	res, err := client.Do(req) //nolint:gosec // dev OpenBao address from the test environment
	if err != nil {
		t.Skipf("dev OpenBao not reachable at %s: %v", addr, err)
	}
	_ = res.Body.Close()
	return &devBao{t: t, addr: addr, root: root, client: client, ctx: ctx}
}

func (b *devBao) do(method, path, token, body string) (int, []byte) {
	b.t.Helper()
	var reader io.Reader
	if body != "" {
		reader = strings.NewReader(body)
	}
	req, err := http.NewRequestWithContext(b.ctx, method, b.addr+path, reader) //nolint:gosec // dev OpenBao address from the test environment
	if err != nil {
		b.t.Fatalf("build %s %s: %v", method, path, err)
	}
	req.Header.Set("X-Vault-Token", token)
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	res, err := b.client.Do(req) //nolint:gosec // dev OpenBao address from the test environment
	if err != nil {
		b.t.Fatalf("%s %s: %v", method, path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, _ := io.ReadAll(io.LimitReader(res.Body, 1<<20))
	return res.StatusCode, raw
}

func randomHex(t *testing.T) string {
	t.Helper()
	buf := make([]byte, 8)
	if _, err := rand.Read(buf); err != nil {
		t.Fatal(err)
	}
	return hex.EncodeToString(buf)
}

func (b *devBao) ensureToolgwMount() {
	b.t.Helper()
	status, _ := b.do(http.MethodGet, "/v1/sys/mounts/toolgw", b.root, "")
	if status == http.StatusOK {
		return
	}
	status, _ = b.do(http.MethodPost, "/v1/sys/mounts/toolgw", b.root, `{"type":"kv-v2"}`)
	if status/100 != 2 {
		b.t.Skipf("dev OpenBao cannot enable toolgw mount (status %d)", status)
	}
}

func (b *devBao) putSecret(path string, fields map[string]string) {
	b.t.Helper()
	body, err := json.Marshal(map[string]any{"data": fields})
	if err != nil {
		b.t.Fatal(err)
	}
	status, _ := b.do(http.MethodPost, "/v1/toolgw/data/"+path, b.root, string(body))
	if status/100 != 2 {
		b.t.Fatalf("write toolgw secret (status %d)", status)
	}
	b.t.Cleanup(func() {
		_, _ = b.do(http.MethodDelete, "/v1/toolgw/metadata/"+path, b.root, "")
	})
}

func (b *devBao) scopedToken(policyText string) string {
	b.t.Helper()
	name := "toolgw-test-" + randomHex(b.t)
	policyJSON, _ := json.Marshal(map[string]string{"policy": policyText})
	status, _ := b.do(http.MethodPut, "/v1/sys/policies/acl/"+name, b.root, string(policyJSON))
	if status/100 != 2 {
		b.t.Skipf("dev OpenBao cannot create policies (status %d)", status)
	}
	b.t.Cleanup(func() { _, _ = b.do(http.MethodDelete, "/v1/sys/policies/acl/"+name, b.root, "") })
	status, raw := b.do(http.MethodPost, "/v1/auth/token/create", b.root, `{"policies":["`+name+`"]}`)
	if status/100 != 2 {
		b.t.Skipf("dev OpenBao cannot create tokens (status %d)", status)
	}
	var tok struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.Auth.ClientToken == "" {
		b.t.Fatalf("decode dev OpenBao token response: %v", err)
	}
	token := tok.Auth.ClientToken
	b.t.Cleanup(func() {
		_, _ = b.do(http.MethodPost, "/v1/auth/token/revoke", b.root, `{"token":"`+token+`"}`)
	})
	return token
}

// TestToolgwOpenBaoRoleReadsProviderSecretsOnly exercises the deployed toolgw
// role against the real dev OpenBao: it may read toolgw/data/providers/*, may
// not write, and may not read another path. A full bearer call then reads its
// token through that role.
func TestToolgwOpenBaoRoleReadsProviderSecretsOnly(t *testing.T) {
	policyBytes, err := os.ReadFile("../../deploy/openbao/toolgw-policy.hcl")
	if err != nil {
		t.Fatalf("read toolgw policy: %v", err)
	}
	policy := string(policyBytes)
	if !strings.Contains(policy, `path "toolgw/data/providers/*"`) || !strings.Contains(policy, `capabilities = ["read"]`) {
		t.Fatal("toolgw policy does not grant read on toolgw/data/providers/*")
	}
	for _, forbidden := range []string{"runtime/", "model-keys/", "transit/", "create", "update", "delete", "list"} {
		if strings.Contains(policy, forbidden) {
			t.Errorf("toolgw policy mentions %q", forbidden)
		}
	}

	b := newDevBao(t)
	b.ensureToolgwMount()
	const canary = "CANARY-DEV-BAO-TOKEN-5f2c"
	secretPath := "providers/dev-" + randomHex(t)
	b.putSecret(secretPath, map[string]string{"token": canary})
	token := b.scopedToken(policy)

	status, raw := b.do(http.MethodGet, "/v1/toolgw/data/"+secretPath, token, "")
	if status != http.StatusOK {
		t.Fatalf("toolgw role read provider secret = %d", status)
	}
	var got struct {
		Data struct {
			Data map[string]string `json:"data"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &got); err != nil || got.Data.Data["token"] != canary {
		t.Fatalf("toolgw role read returned the wrong secret")
	}
	if status, _ := b.do(http.MethodPost, "/v1/toolgw/data/"+secretPath, token, `{"data":{"token":"written"}}`); status != http.StatusForbidden {
		t.Fatalf("toolgw role write = %d, want 403", status)
	}
	if status, _ := b.do(http.MethodGet, "/v1/runtime/data/telemetry/tenancy-tag", token, ""); status != http.StatusForbidden {
		t.Fatalf("toolgw role read runtime secret = %d, want 403", status)
	}

	e := newEnv(t, envOpts{allowLocal: true, openBaoAddress: b.addr, openBaoToken: token})
	up := newFakeProvider(t, "ok")
	e.putProvider(toolgw.Provider{
		Name: "devbao", Endpoint: up.srv.URL, Dev: true,
		Auth:          toolgw.Auth{Mode: toolgw.AuthBearer, TokenRef: "toolgw/" + secretPath + "#token"},
		DefaultPolicy: defaultPolicy(), Grants: localGrant(),
	})
	tok := e.mint("t1", "devbao", "ok")
	res := callProviderEventually(t, e, tok, "devbao_ok")
	if res.IsError {
		t.Fatalf("devbao call = %+v", res)
	}
	_, auth, _ := up.snapshot()
	if len(auth) == 0 || auth[len(auth)-1] != "Bearer "+canary {
		t.Fatalf("upstream Authorization = %v, want bearer secret from dev OpenBao", auth)
	}
	if strings.Contains(textOf(res), canary) {
		t.Fatal("call result leaked the provider secret")
	}
}
