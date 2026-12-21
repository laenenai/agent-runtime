package modelkeys_test

import (
	"bytes"
	"context"
	"crypto/hkdf"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/modelkeys"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

type fakeBao struct {
	mu      sync.Mutex
	secrets map[string]fakeSecret // "mount/path" -> current
	calls   int
	fail    bool
}

type fakeSecret struct {
	value   string
	version int
}

func newFakeBao(t *testing.T) (*fakeBao, *httptest.Server) {
	t.Helper()
	f := &fakeBao{secrets: map[string]fakeSecret{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.calls++
		if r.Header.Get("X-Vault-Token") != "runtime-token" {
			http.Error(w, "permission denied", http.StatusForbidden)
			return
		}
		if f.fail {
			http.Error(w, "unavailable CANARY-BAO-BODY", http.StatusInternalServerError)
			return
		}
		// /v1/<mount>/data/<path>
		rest := strings.TrimPrefix(r.URL.Path, "/v1/")
		parts := strings.SplitN(rest, "/data/", 2)
		if len(parts) != 2 {
			http.NotFound(w, r)
			return
		}
		sec, ok := f.secrets[parts[0]+"/"+parts[1]]
		if !ok {
			http.Error(w, `{"errors":["secret not found"]}`, http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": map[string]any{
				"data":     map[string]string{"key": sec.value},
				"metadata": map[string]any{"version": sec.version},
			},
		})
	}))
	t.Cleanup(srv.Close)
	return f, srv
}

func (f *fakeBao) set(mountPath, value string, version int) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.secrets[mountPath] = fakeSecret{value: value, version: version}
}

func (f *fakeBao) setFail(fail bool) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.fail = fail
}

func (f *fakeBao) callCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

type clock struct {
	mu  sync.Mutex
	now time.Time
}

func (c *clock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *clock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.now = c.now.Add(d)
}

func newResolver(t *testing.T, srv *httptest.Server, now func() time.Time) *modelkeys.Resolver {
	t.Helper()
	r, err := modelkeys.New(modelkeys.Config{
		Address: srv.URL,
		Token:   "runtime-token",
		Now:     now,
	})
	if err != nil {
		t.Fatalf("modelkeys.New: %v", err)
	}
	return r
}

func TestModelKeyCachesRefreshesAndExpires(t *testing.T) {
	f, srv := newFakeBao(t)
	f.set("model-keys/app", "key-v1", 1)
	clk := &clock{now: time.Unix(1_000_000, 0)}
	r := newResolver(t, srv, clk.Now)
	ctx := context.Background()

	got, err := r.ModelKey(ctx, "model-keys/app")
	if err != nil || got != "key-v1" {
		t.Fatalf("ModelKey = (%q, %v), want key-v1", got, err)
	}
	if _, err := r.ModelKey(ctx, "model-keys/app"); err != nil {
		t.Fatalf("second ModelKey: %v", err)
	}
	if calls := f.callCount(); calls != 1 {
		t.Fatalf("OpenBao reads = %d, want 1 (cached)", calls)
	}

	clk.advance(4 * time.Minute)
	if _, err := r.ModelKey(ctx, "model-keys/app"); err != nil {
		t.Fatalf("ModelKey at 4m: %v", err)
	}
	if calls := f.callCount(); calls != 1 {
		t.Fatalf("OpenBao reads at 4m = %d, want 1", calls)
	}

	f.set("model-keys/app", "key-v2", 2)
	clk.advance(time.Minute)
	got, err = r.ModelKey(ctx, "model-keys/app")
	if err != nil || got != "key-v2" {
		t.Fatalf("ModelKey at 5m = (%q, %v), want key-v2", got, err)
	}
	if calls := f.callCount(); calls != 2 {
		t.Fatalf("OpenBao reads at 5m = %d, want 2", calls)
	}

	// After 5 more minutes the refresh fails; the cached key is under 15m old
	// and may still stand in.
	f.setFail(true)
	clk.advance(5 * time.Minute)
	got, err = r.ModelKey(ctx, "model-keys/app")
	if err != nil || got != "key-v2" {
		t.Fatalf("ModelKey with failed refresh under 15m = (%q, %v), want cached key-v2", got, err)
	}

	// Past 15 minutes since the last successful read (which was at 5m): fail
	// closed.
	clk.advance(16 * time.Minute)
	if got, err := r.ModelKey(ctx, "model-keys/app"); !errors.Is(err, modelkeys.ErrKeyUnavailable) || got != "" {
		t.Fatalf("ModelKey after 16m unreadable = (%q, %v), want ErrKeyUnavailable", got, err)
	}
}

func TestModelKeyNeverReadFailsClosed(t *testing.T) {
	f, srv := newFakeBao(t)
	f.setFail(true)
	r := newResolver(t, srv, func() time.Time { return time.Unix(1_000_000, 0) })
	if got, err := r.ModelKey(context.Background(), "model-keys/app"); !errors.Is(err, modelkeys.ErrKeyUnavailable) || got != "" {
		t.Fatalf("ModelKey = (%q, %v), want ErrKeyUnavailable", got, err)
	}
}

func TestModelKeySecretNotInError(t *testing.T) {
	const canary = "CANARY-SECRET-VALUE"
	f, srv := newFakeBao(t)
	// A server error body carries the canary; it must not reach the error.
	f.set("model-keys/app", canary, 1)
	f.setFail(true)
	r := newResolver(t, srv, func() time.Time { return time.Unix(1_000_000, 0) })
	_, err := r.ModelKey(context.Background(), "model-keys/app")
	if err == nil {
		t.Fatal("expected an error")
	}
	if strings.Contains(err.Error(), canary) || strings.Contains(err.Error(), "CANARY-BAO-BODY") {
		t.Fatalf("error leaks the response or secret: %v", err)
	}
}

func TestTenancyTagMatchesSpec(t *testing.T) {
	const (
		secret  = "tenancy-secret-value"
		version = 3
		appName = "kin"
	)
	f, srv := newFakeBao(t)
	f.set("runtime/telemetry/tenancy-tag", secret, version)
	r := newResolver(t, srv, func() time.Time { return time.Unix(1_000_000, 0) })
	app, err := telemetry.NewAppName(appName)
	if err != nil {
		t.Fatal(err)
	}
	tk := tenancy.KeyFor("https://kin.example", "tenant-1")
	got, err := r.TenancyTag(context.Background(), app, tk)
	if err != nil {
		t.Fatalf("TenancyTag: %v", err)
	}
	want := independentTag(secret, version, appName, tk.String())
	if got != want {
		t.Fatalf("TenancyTag = %q, want %q", got, want)
	}
	if !regexp.MustCompile(`^tm[1-9][0-9]*_[0-9a-f]{32}$`).MatchString(got) {
		t.Fatalf("tag %q does not match the contract pattern", got)
	}
	if strings.Contains(got, tk.String()) || got == tk.String() {
		t.Fatalf("tag contains the tn_ key")
	}
}

func independentTag(secret string, version int, app, tk string) string {
	h := hmac.New(sha256.New, []byte(secret))
	for _, p := range []string{"tenancy-metadata", app, tk} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p))) //nolint:gosec // short test strings
		h.Write(n[:])
		h.Write([]byte(p))
	}
	return fmt.Sprintf("tm%d_%s", version, hex.EncodeToString(h.Sum(nil)[:16]))
}

// TestTenancyTagRotation proves a new secret version produces a new tm<v>_ tag
// for the same app and tenancy, and the old version's tag differs.
func TestTenancyTagRotation(t *testing.T) {
	fb, bsrv := newFakeBao(t)
	fb.set("runtime/telemetry/tenancy-tag", "secret-v1", 1)
	clk := &clock{now: time.Unix(1_000_000, 0)}
	r := newResolver(t, bsrv, clk.Now)
	app, _ := telemetry.NewAppName("kin")
	tk := tenancy.KeyFor("https://kin.example", "tenant-1")
	ctx := context.Background()

	first, err := r.TenancyTag(ctx, app, tk)
	if err != nil {
		t.Fatalf("first TenancyTag: %v", err)
	}
	if !strings.HasPrefix(first, "tm1_") {
		t.Fatalf("first tag = %q, want tm1_", first)
	}

	fb.set("runtime/telemetry/tenancy-tag", "secret-v2", 2)
	clk.advance(5 * time.Minute)
	second, err := r.TenancyTag(ctx, app, tk)
	if err != nil {
		t.Fatalf("second TenancyTag: %v", err)
	}
	if !strings.HasPrefix(second, "tm2_") {
		t.Fatalf("second tag = %q, want tm2_", second)
	}
	if first == second {
		t.Fatalf("tags did not change across rotation: %q", first)
	}
	if second != independentTag("secret-v2", 2, "kin", tk.String()) {
		t.Fatalf("second tag does not match the version-2 secret")
	}
}

// TestTenancyTagSecretFailsClosedUnit proves a never-readable or stale secret
// fails closed at the resolver level.
func TestTenancyTagSecretFailsClosedUnit(t *testing.T) {
	f, srv := newFakeBao(t)
	clk := &clock{now: time.Unix(1_000_000, 0)}
	r := newResolver(t, srv, clk.Now)
	app, _ := telemetry.NewAppName("kin")
	tk := tenancy.KeyFor("https://kin.example", "tenant-1")
	if tag, err := r.TenancyTag(context.Background(), app, tk); !errors.Is(err, modelkeys.ErrKeyUnavailable) || tag != "" {
		t.Fatalf("never readable: (%q, %v), want ErrKeyUnavailable", tag, err)
	}
	f.set("runtime/telemetry/tenancy-tag", "secret-v1", 1)
	if _, err := r.TenancyTag(context.Background(), app, tk); err != nil {
		t.Fatalf("readable: %v", err)
	}
	f.setFail(true)
	clk.advance(16 * time.Minute)
	if tag, err := r.TenancyTag(context.Background(), app, tk); !errors.Is(err, modelkeys.ErrKeyUnavailable) || tag != "" {
		t.Fatalf("stale secret: (%q, %v), want ErrKeyUnavailable", tag, err)
	}
}

// TestTenancyTagSecretNotInAppPolicies proves an app policy (the conn/ and
// model-keys/ paths an app may hold) grants nothing on runtime/telemetry/, and
// that a real dev OpenBao denies an app identity's read of the tenancy-tag
// secret.
func TestTenancyTagSecretNotInAppPolicies(t *testing.T) {
	appPolicy := `path "conn/ap_0123456789abcdef/data/+/+" { capabilities = ["create", "update", "delete"] }
path "conn/ap_0123456789abcdef/metadata/+/+" { capabilities = ["delete"] }
path "model-keys/data/kin" { capabilities = ["read"] }
`
	if strings.Contains(appPolicy, "runtime/telemetry") {
		t.Fatalf("app policy names runtime/telemetry: %s", appPolicy)
	}
	// No policy file the repository ships, other than the runtime's own,
	// names the tenancy-tag path. (artctl creates no per-app OpenBao policy
	// yet; the app-shaped policy above stands in for the conn/ and
	// model-keys/ grants the contract describes.)
	runtimePolicy, err := os.ReadFile("../../deploy/openbao/runtime-policy.hcl")
	if err != nil {
		t.Fatalf("read runtime policy: %v", err)
	}
	if !strings.Contains(string(runtimePolicy), `path "runtime/data/telemetry/tenancy-tag"`) {
		t.Fatal("the runtime policy does not grant the tenancy-tag read")
	}
	policies, err := filepath.Glob("../../deploy/openbao/*.hcl")
	if err != nil {
		t.Fatalf("glob policies: %v", err)
	}
	for _, p := range policies {
		if filepath.Base(p) == "runtime-policy.hcl" {
			continue
		}
		raw, err := os.ReadFile(p) //nolint:gosec // repository files
		if err != nil {
			t.Fatalf("read %s: %v", p, err)
		}
		if strings.Contains(string(raw), "runtime/") {
			t.Errorf("%s names a runtime/ path", p)
		}
	}

	addr := os.Getenv("OPENBAO_ADDR")
	if addr == "" {
		addr = "http://127.0.0.1:18210"
	}
	root := os.Getenv("OPENBAO_TOKEN")
	if root == "" {
		root = "dev-root-token"
	}
	client := &http.Client{Timeout: 2 * time.Second}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	healthReq, err := http.NewRequestWithContext(ctx, http.MethodGet, addr+"/v1/sys/health", nil) //nolint:gosec // the dev OpenBao address from the environment
	if err != nil {
		t.Fatalf("build health request: %v", err)
	}
	res, err := client.Do(healthReq) //nolint:gosec // the dev OpenBao address from the environment
	if err != nil {
		t.Skipf("dev OpenBao not reachable at %s: %v", addr, err)
	}
	_ = res.Body.Close()

	policyName := fmt.Sprintf("modelkeys-test-%d", time.Now().UnixNano())
	do := func(method, path string, token string, body string) (int, []byte) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, addr+path, strings.NewReader(body)) //nolint:gosec // the dev OpenBao address from the environment
		if err != nil {
			t.Fatalf("build %s %s: %v", method, path, err)
		}
		req.Header.Set("X-Vault-Token", token)
		if body != "" {
			req.Header.Set("Content-Type", "application/json")
		}
		res, err := client.Do(req) //nolint:gosec // the dev OpenBao address from the environment
		if err != nil {
			t.Fatalf("%s %s: %v", method, path, err)
		}
		defer func() { _ = res.Body.Close() }()
		raw, _ := io.ReadAll(res.Body)
		return res.StatusCode, raw
	}

	policyJSON, _ := json.Marshal(map[string]string{"policy": appPolicy})
	var raw []byte
	var status int
	if status, raw = do(http.MethodPut, "/v1/sys/policies/acl/"+policyName, root, string(policyJSON)); status/100 != 2 {
		t.Skipf("dev OpenBao cannot create policies (status %d): %s", status, raw)
	}
	defer do(http.MethodDelete, "/v1/sys/policies/acl/"+policyName, root, "")
	status, raw = do(http.MethodPost, "/v1/auth/token/create", root, fmt.Sprintf(`{"policies":[%q]}`, policyName))
	if status/100 != 2 {
		t.Skipf("dev OpenBao cannot create tokens (status %d): %s", status, raw)
	}
	var tok struct {
		Auth struct {
			ClientToken string `json:"client_token"`
		} `json:"auth"`
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.Auth.ClientToken == "" {
		t.Fatalf("decode token response: %v (%s)", err, raw)
	}
	appToken := tok.Auth.ClientToken
	defer do(http.MethodPost, "/v1/auth/token/revoke", root, fmt.Sprintf(`{"token":%q}`, appToken))

	status, raw = do(http.MethodGet, "/v1/runtime/data/telemetry/tenancy-tag", appToken, "")
	if status != http.StatusForbidden {
		t.Fatalf("app identity read runtime/telemetry/tenancy-tag = %d (%s), want 403", status, raw)
	}

	// Positive control: the runtime's own policy is not denied the same read,
	// so the 403 above is the app policy's, not the server's.
	runtimeName := policyName + "-runtime"
	runtimeJSON, _ := json.Marshal(map[string]string{"policy": string(runtimePolicy)})
	if status, raw = do(http.MethodPut, "/v1/sys/policies/acl/"+runtimeName, root, string(runtimeJSON)); status/100 != 2 {
		t.Fatalf("create runtime policy (status %d): %s", status, raw)
	}
	defer do(http.MethodDelete, "/v1/sys/policies/acl/"+runtimeName, root, "")
	status, raw = do(http.MethodPost, "/v1/auth/token/create", root, fmt.Sprintf(`{"policies":[%q]}`, runtimeName))
	if status/100 != 2 {
		t.Fatalf("create runtime token (status %d): %s", status, raw)
	}
	if err := json.Unmarshal(raw, &tok); err != nil || tok.Auth.ClientToken == "" {
		t.Fatalf("decode runtime token response: %v", err)
	}
	runtimeToken := tok.Auth.ClientToken
	defer do(http.MethodPost, "/v1/auth/token/revoke", root, fmt.Sprintf(`{"token":%q}`, runtimeToken))
	if status, _ = do(http.MethodGet, "/v1/runtime/data/telemetry/tenancy-tag", runtimeToken, ""); status == http.StatusForbidden {
		t.Fatal("the runtime policy is denied the tenancy-tag read: the app-denial check proves nothing")
	}
	if strings.Contains(string(raw), "tenancy-secret") {
		t.Fatalf("denied response carried a secret value")
	}
}

// TestWriteTenancyTagSecret proves init creates the first version once
// (check-and-set 0) and leaves an existing secret alone, rotate writes a new
// version, and each write is a fresh random value.
func TestWriteTenancyTagSecret(t *testing.T) {
	var mu sync.Mutex
	var versions []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		if r.Header.Get("X-Vault-Token") != "operator-token" || r.URL.Path != "/v1/runtime/data/telemetry/tenancy-tag" {
			http.Error(w, "denied", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodGet {
			if len(versions) == 0 {
				http.NotFound(w, r)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{
				"data": map[string]string{"key": versions[len(versions)-1]}, "metadata": map[string]any{"version": len(versions)},
			}})
			return
		}
		var body struct {
			Data    map[string]string `json:"data"`
			Options *struct {
				CAS int `json:"cas"`
			} `json:"options"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil || len(body.Data["key"]) != 64 {
			http.Error(w, "bad body", http.StatusBadRequest)
			return
		}
		if body.Options != nil && body.Options.CAS != len(versions) {
			http.Error(w, `{"errors":["check-and-set parameter did not match the current version"]}`, http.StatusBadRequest)
			return
		}
		versions = append(versions, body.Data["key"])
		_ = json.NewEncoder(w).Encode(map[string]any{"data": map[string]any{"version": len(versions)}})
	}))
	t.Cleanup(srv.Close)
	ctx := context.Background()

	v, created, err := modelkeys.WriteTenancyTagSecret(ctx, srv.URL, "operator-token", false)
	if err != nil || !created || v != 1 {
		t.Fatalf("first init = (%d, %v, %v), want (1, true, nil)", v, created, err)
	}
	v, created, err = modelkeys.WriteTenancyTagSecret(ctx, srv.URL, "operator-token", false)
	if err != nil || created || v != 1 {
		t.Fatalf("second init = (%d, %v, %v), want the existing version 1 untouched", v, created, err)
	}
	v, created, err = modelkeys.WriteTenancyTagSecret(ctx, srv.URL, "operator-token", true)
	if err != nil || !created || v != 2 {
		t.Fatalf("rotate = (%d, %v, %v), want (2, true, nil)", v, created, err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(versions) != 2 || versions[0] == versions[1] {
		t.Fatalf("writes = %d, distinct = %v; want two distinct random values", len(versions), len(versions) == 2 && versions[0] != versions[1])
	}
}

// TestAbandonKeyMAC (R3 Task 16, I-A): the abandon idempotency key's MAC is
// HMAC-SHA256, under an HKDF-SHA256 subkey of the runtime's shared
// tenancy-tag secret (info "agent-runtime/abandon-idempotency/v1", 32 bytes),
// over the run id and the hour; truncated to 16 bytes and base64url without
// padding. It differs per run and per hour, and an unreadable secret fails
// closed.
func TestAbandonKeyMAC(t *testing.T) {
	const secret = "tenancy-secret-value"
	f, srv := newFakeBao(t)
	f.set("runtime/telemetry/tenancy-tag", secret, 2)
	r := newResolver(t, srv, func() time.Time { return time.Unix(1_000_000, 0) })
	got, err := r.AbandonKeyMAC(context.Background(), "run-1", 490000)
	if err != nil {
		t.Fatalf("AbandonKeyMAC: %v", err)
	}
	subkey, err := hkdf.Key(sha256.New, []byte(secret), nil, "agent-runtime/abandon-idempotency/v1", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	h := hmac.New(sha256.New, subkey)
	for _, p := range []string{"run-1", "490000"} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p))) //nolint:gosec // short test strings
		h.Write(n[:])
		h.Write([]byte(p))
	}
	if want := base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16]); got != want {
		t.Fatalf("AbandonKeyMAC = %q, want %q", got, want)
	}
	other, _ := r.AbandonKeyMAC(context.Background(), "run-2", 490000)
	later, _ := r.AbandonKeyMAC(context.Background(), "run-1", 490001)
	if other == got || later == got {
		t.Fatal("the MAC does not depend on the run and the hour")
	}
	_, srv2 := newFakeBao(t)
	r2 := newResolver(t, srv2, func() time.Time { return time.Unix(1_000_000, 0) })
	if _, err := r2.AbandonKeyMAC(context.Background(), "run-1", 490000); !errors.Is(err, modelkeys.ErrKeyUnavailable) {
		t.Fatalf("AbandonKeyMAC without the secret = %v, want ErrKeyUnavailable", err)
	}
}

// TestAbandonKeyRotation (owed from R3 Task 16): rotating the tenancy-tag
// secret changes the abandon MAC for the same run and hour, and the new MAC is
// the one the new secret's subkey gives. A key planted under the old secret
// is not the key the sweep uses after the rotation.
func TestAbandonKeyRotation(t *testing.T) {
	fb, srv := newFakeBao(t)
	fb.set("runtime/telemetry/tenancy-tag", "secret-v1", 1)
	clk := &clock{now: time.Unix(1_000_000, 0)}
	r := newResolver(t, srv, clk.Now)
	ctx := context.Background()
	before, err := r.AbandonKeyMAC(ctx, "run-1", 490000)
	if err != nil {
		t.Fatalf("AbandonKeyMAC before rotation: %v", err)
	}
	fb.set("runtime/telemetry/tenancy-tag", "secret-v2", 2)
	clk.advance(5 * time.Minute)
	after, err := r.AbandonKeyMAC(ctx, "run-1", 490000)
	if err != nil {
		t.Fatalf("AbandonKeyMAC after rotation: %v", err)
	}
	if before == after {
		t.Fatalf("the abandon MAC did not change across the secret rotation: %q", after)
	}
	subkey, err := hkdf.Key(sha256.New, []byte("secret-v2"), nil, "agent-runtime/abandon-idempotency/v1", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	h := hmac.New(sha256.New, subkey)
	for _, p := range []string{"run-1", "490000"} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p))) //nolint:gosec // short test strings
		h.Write(n[:])
		h.Write([]byte(p))
	}
	if want := base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16]); after != want {
		t.Fatalf("AbandonKeyMAC after rotation = %q, want the version-2 secret's MAC %q", after, want)
	}
}

// TestDerivedKeySeparation (R3 Task 16): a key derived from the shared
// secret is neither the raw secret nor the output of another info string, so
// the abandon MAC key and the tenancy tag's key never coincide.
func TestDerivedKeySeparation(t *testing.T) {
	const secret = "tenancy-secret-value-with-32-bytes!"
	abandon := modelkeys.DeriveKeyForTest(secret, "agent-runtime/abandon-idempotency/v1")
	if len(abandon) != 32 {
		t.Fatalf("subkey length = %d, want 32", len(abandon))
	}
	if bytes.Equal(abandon, []byte(secret)) || bytes.Equal(abandon, []byte(secret)[:32]) {
		t.Fatal("the abandon subkey equals the raw secret")
	}
	for _, info := range []string{"agent-runtime/abandon-idempotency/v2", "agent-runtime/other/v1", ""} {
		if bytes.Equal(abandon, modelkeys.DeriveKeyForTest(secret, info)) {
			t.Fatalf("the abandon subkey equals the subkey for info %q", info)
		}
	}
	if bytes.Equal(abandon, modelkeys.DeriveKeyForTest(secret+"x", "agent-runtime/abandon-idempotency/v1")) {
		t.Fatal("the abandon subkey does not depend on the secret")
	}
}

// TestMCPIdempotencyKey (R3 Task 16g): an MCP call's Idempotency-Key is
// "mcp:" + HMAC-SHA256, under the HKDF-SHA256 subkey (info
// "agent-runtime/mcp-idempotency/v1") of the shared tenancy-tag secret, over
// the length-prefixed run and step ids, truncated to 16 bytes, base64url. It
// is the same for the same run and step (replay), differs per run and per
// step, is not the old "<run>/<step>" nor contains either id, differs under
// another secret, and an unreadable secret fails closed.
func TestMCPIdempotencyKey(t *testing.T) {
	const secret = "tenancy-secret-value"
	f, srv := newFakeBao(t)
	f.set("runtime/telemetry/tenancy-tag", secret, 2)
	r := newResolver(t, srv, func() time.Time { return time.Unix(1_000_000, 0) })
	ctx := context.Background()
	got, err := r.MCPIdempotencyKey(ctx, "run-1", "step-7")
	if err != nil {
		t.Fatalf("MCPIdempotencyKey: %v", err)
	}
	subkey, err := hkdf.Key(sha256.New, []byte(secret), nil, "agent-runtime/mcp-idempotency/v1", 32)
	if err != nil {
		t.Fatalf("hkdf: %v", err)
	}
	h := hmac.New(sha256.New, subkey)
	for _, p := range []string{"run-1", "step-7"} {
		var n [4]byte
		binary.BigEndian.PutUint32(n[:], uint32(len(p))) //nolint:gosec // short test strings
		h.Write(n[:])
		h.Write([]byte(p))
	}
	if want := "mcp:" + base64.RawURLEncoding.EncodeToString(h.Sum(nil)[:16]); got != want {
		t.Fatalf("MCPIdempotencyKey = %q, want %q", got, want)
	}
	again, _ := r.MCPIdempotencyKey(ctx, "run-1", "step-7")
	if again != got {
		t.Fatalf("the key is not deterministic: %q then %q", got, again)
	}
	otherRun, _ := r.MCPIdempotencyKey(ctx, "run-2", "step-7")
	otherStep, _ := r.MCPIdempotencyKey(ctx, "run-1", "step-8")
	// Length prefixes: ("run-1", "step-7") and ("run-1s", "tep-7") differ.
	shifted, _ := r.MCPIdempotencyKey(ctx, "run-1s", "tep-7")
	if otherRun == got || otherStep == got || shifted == got {
		t.Fatal("the key does not bind the run and the step")
	}
	if got == "run-1/step-7" || strings.Contains(got, "run-1") || strings.Contains(got, "step-7") {
		t.Fatalf("the key %q is derivable from the run and step ids", got)
	}
	if modelkeys.MCPIdempotencyKeyWith(modelkeys.DeriveKeyForTest(secret+"x", "agent-runtime/mcp-idempotency/v1"), "run-1", "step-7") == got {
		t.Fatal("the key does not depend on the secret")
	}
	if modelkeys.MCPIdempotencyKeyWith(modelkeys.DeriveKeyForTest(secret, "agent-runtime/abandon-idempotency/v1"), "run-1", "step-7") == got {
		t.Fatal("the MCP key shares the abandon key's subkey")
	}
	_, srv2 := newFakeBao(t)
	r2 := newResolver(t, srv2, func() time.Time { return time.Unix(1_000_000, 0) })
	if _, err := r2.MCPIdempotencyKey(ctx, "run-1", "step-7"); !errors.Is(err, modelkeys.ErrKeyUnavailable) {
		t.Fatalf("MCPIdempotencyKey without the secret = %v, want ErrKeyUnavailable", err)
	}
}
