package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// startDevIssuer builds the dev issuer on a temporary key and serves it.
func startDevIssuer(t *testing.T) (*httptest.Server, config) {
	t.Helper()
	cfg := config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
	}
	dev, err := newDevIssuer(cfg)
	if err != nil {
		t.Fatalf("newDevIssuer: %v", err)
	}
	srv := httptest.NewServer(dev.handler())
	t.Cleanup(srv.Close)
	// The issuer in a signed object must match the URL the registry pinned, and
	// an httptest URL is only known once the server is listening.
	dev.issuer = srv.URL
	cfg.Issuer = srv.URL
	return srv, cfg
}

// TestDevIssuerGrantsOutputStorage proves the development reference for the
// app's side: POST /grant returns a signed policy under dev/<thread>/<run>/,
// a positive size bound and a future expiry, plus the age recipient the
// runtime encrypts to and the identity the CLI uses to open the result. The S3
// secret never appears in the answer.
func TestDevIssuerGrantsOutputStorage(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/grant", strings.NewReader(`{"thread":"th1"}`))
	if err != nil {
		t.Fatalf("build POST /grant: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /grant: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	body, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read grant: %v", err)
	}
	var got grantResponse
	if err := json.Unmarshal(body, &got); err != nil {
		t.Fatalf("decode grant: %v", err)
	}
	if got.URL == "" || got.Fields["key"] == "" {
		t.Fatalf("grant = %+v, want a URL and a key template", got)
	}
	if !strings.HasPrefix(got.Fields["key"], "dev/th1/") || !strings.Contains(got.Fields["key"], "${filename}") {
		t.Errorf("key = %q, want dev/th1/<run>/${filename}", got.Fields["key"])
	}
	if got.MaxBytes <= 0 || !got.Expires.After(time.Now()) {
		t.Errorf("grant bounds = %d/%v, want positive and in the future", got.MaxBytes, got.Expires)
	}
	if !strings.HasPrefix(got.Recipient, "age1") || !strings.HasPrefix(got.Identity, "AGE-SECRET-KEY-") {
		t.Errorf("age pair = %q/%q, want an age recipient and identity", got.Recipient, got.Identity)
	}
	if strings.Contains(string(body), "dev-secret") {
		t.Error("the grant response contains the S3 secret key")
	}

	bad, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/grant", strings.NewReader(`{"thread":"../../etc"}`))
	if err != nil {
		t.Fatalf("build bad POST /grant: %v", err)
	}
	bad.Header.Set("Content-Type", "application/json")
	badRes, err := srv.Client().Do(bad)
	if err != nil {
		t.Fatalf("bad POST /grant: %v", err)
	}
	defer func() { _ = badRes.Body.Close() }()
	if badRes.StatusCode != http.StatusBadRequest {
		t.Errorf("invalid thread status = %d, want 400", badRes.StatusCode)
	}
}

// TestDevIssuerKeyFileIsPrivateAndStable proves the signing key survives a
// restart (so objects already issued stay verifiable) and is readable only by
// its owner.
func TestDevIssuerKeyFileIsPrivateAndStable(t *testing.T) {
	t.Parallel()
	cfg := config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
	}
	first, err := newDevIssuer(cfg)
	if err != nil {
		t.Fatalf("newDevIssuer: %v", err)
	}
	appInfo, err := os.Stat(cfg.ES256KeyFile)
	if err != nil {
		t.Fatalf("stat ES256 key file: %v", err)
	}
	if perm := appInfo.Mode().Perm(); perm != 0o600 {
		t.Errorf("ES256 key file mode = %04o, want 0600", perm)
	}

	second, err := newDevIssuer(cfg)
	if err != nil {
		t.Fatalf("newDevIssuer again: %v", err)
	}
	if first.appKid != second.appKid {
		t.Errorf("App key id changed across restarts: %q then %q", first.appKid, second.appKid)
	}
}

// TestDevIssuerJWKS proves the key set is published and is a JSON key list:
// the ES256 key that signs the app objects. E-6 removed the Ed25519 run-token
// key outright.
func TestDevIssuerJWKS(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)

	req, err := http.NewRequestWithContext(context.Background(), http.MethodGet,
		srv.URL+"/.well-known/jwks.json", nil)
	if err != nil {
		t.Fatalf("build GET jwks: %v", err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("GET jwks: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	if ct := res.Header.Get("Content-Type"); !strings.Contains(ct, "application/json") {
		t.Errorf("content type = %q, want JSON", ct)
	}
	var set struct {
		Keys []struct {
			Kty string `json:"kty"`
			Kid string `json:"kid"`
			Crv string `json:"crv"`
		} `json:"keys"`
	}
	if err := json.NewDecoder(res.Body).Decode(&set); err != nil {
		t.Fatalf("decode jwks: %v", err)
	}
	if len(set.Keys) != 1 {
		t.Fatalf("jwks = %+v, want exactly the ES256 App key", set.Keys)
	}
	for _, key := range set.Keys {
		if key.Kid == "" {
			t.Errorf("a published key has no kid: %+v", key)
		}
		if key.Kty+"/"+key.Crv != "EC/P-256" {
			t.Errorf("jwks = %+v, want EC/P-256 only", set.Keys)
		}
	}
}

// TestDevIssuerRefusesNonLoopback proves the server never listens beyond the
// loopback interface: it hands out signed objects without authenticating anyone.
func TestDevIssuerRefusesNonLoopback(t *testing.T) {
	t.Parallel()
	cfg := config{
		Addr:         ":0",
		Issuer:       "https://dev.example",
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
	}
	err := run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("run error = %v, want a loopback refusal", err)
	}
}

// TestTokenResponseHasNoPrivateKey proves the HTTP surface never returns key
// material: only the signed object and its lifetime. /watch stands in for
// every object endpoint, which all answer in the same shape.
func TestTokenResponseHasNoPrivateKey(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/watch", strings.NewReader(`{"tenant":"t1","run":"r1"}`))
	if err != nil {
		t.Fatalf("build POST /watch: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /watch: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		t.Fatalf("status = %d, want 200", res.StatusCode)
	}
	var got tokenResponse
	if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
		t.Fatalf("decode token response: %v", err)
	}
	encoded, err := json.Marshal(got)
	if err != nil {
		t.Fatalf("marshal response: %v", err)
	}
	for _, forbidden := range []string{"private", "seed", "PRIVATE"} {
		if bytes.Contains(encoded, []byte(forbidden)) {
			t.Errorf("token response contains %q: %s", forbidden, encoded)
		}
	}
}

// TestIssuerInputPresigns proves the development stand-in for the app's input
// side: POST /input stores the body in the dev bucket and answers with the
// name, the plaintext SHA-256 and a presigned GET URL that returns the bytes.
// A name that is not one plain path segment is refused before anything is
// stored.
func TestIssuerInputPresigns(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)
	dev, err := newDevIssuer(config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
		S3URL:        sw.S3URL,
		S3Bucket:     sw.Bucket,
		S3AccessKey:  sw.AccessKey,
		S3SecretKey:  sw.SecretKey,
	})
	if err != nil {
		t.Fatalf("newDevIssuer: %v", err)
	}
	srv := httptest.NewServer(dev.handler())
	t.Cleanup(srv.Close)

	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	body := []byte("%PDF-1.7 not really a pdf\n")
	req, err := http.NewRequestWithContext(ctx, http.MethodPost,
		srv.URL+"/input?name="+url.QueryEscape("my report.pdf"), bytes.NewReader(body))
	if err != nil {
		t.Fatalf("build POST /input: %v", err)
	}
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /input: %v", err)
	}
	raw, err := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if err != nil {
		t.Fatalf("read POST /input: %v", err)
	}
	if res.StatusCode != http.StatusOK {
		t.Fatalf("POST /input status = %d: %s", res.StatusCode, raw)
	}
	var got struct {
		Name   string `json:"name"`
		URL    string `json:"url"`
		SHA256 string `json:"sha256"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode POST /input: %v", err)
	}
	sum := sha256.Sum256(body)
	if got.Name != "my report.pdf" || got.SHA256 != hex.EncodeToString(sum[:]) {
		t.Errorf("answer = name %q sha256 %q, want %q and %x", got.Name, got.SHA256, "my report.pdf", sum)
	}
	if !strings.HasPrefix(got.URL, sw.S3URL+"/") || !strings.Contains(got.URL, "/inputs/") {
		t.Errorf("url does not name the dev bucket's inputs/ prefix")
	}
	if strings.Contains(string(raw), sw.SecretKey) {
		t.Error("the answer contains the S3 secret key")
	}

	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, got.URL, nil)
	if err != nil {
		t.Fatalf("build GET: %v", err)
	}
	getRes, err := http.DefaultClient.Do(getReq)
	if err != nil {
		t.Fatal("GET the presigned URL failed")
	}
	fetched, err := io.ReadAll(getRes.Body)
	_ = getRes.Body.Close()
	if err != nil {
		t.Fatalf("read the presigned GET: %v", err)
	}
	if getRes.StatusCode != http.StatusOK || !bytes.Equal(fetched, body) {
		t.Fatalf("presigned GET = %d %q, want 200 %q", getRes.StatusCode, fetched, body)
	}

	for _, bad := range []string{"", "../x", "a/b", `a\b`, ".."} {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost,
			srv.URL+"/input?name="+url.QueryEscape(bad), bytes.NewReader(body))
		if err != nil {
			t.Fatalf("build bad POST /input: %v", err)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("bad POST /input: %v", err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusBadRequest {
			t.Errorf("name %q: status = %d, want 400", bad, res.StatusCode)
		}
	}
}

// postJSON posts body to path and returns the status and raw answer.
func postJSON(t *testing.T, srv *httptest.Server, path, body string) (int, []byte) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+path, strings.NewReader(body))
	if err != nil {
		t.Fatalf("build POST %s: %v", path, err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST %s: %v", path, err)
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(res.Body)
	if err != nil {
		t.Fatalf("read POST %s: %v", path, err)
	}
	return res.StatusCode, raw
}

// TestDevIssuerDefaultPort proves the default listen address and issuer are
// 18095, not App's development server's 18090.
func TestDevIssuerDefaultPort(t *testing.T) {
	t.Parallel()
	cfg := configFromFlags(nil)
	if cfg.Addr != "127.0.0.1:18095" {
		t.Errorf("default -addr = %q, want 127.0.0.1:18095", cfg.Addr)
	}
	if cfg.Issuer != "http://127.0.0.1:18095" {
		t.Errorf("default -issuer = %q, want http://127.0.0.1:18095", cfg.Issuer)
	}
}

// appTestRegistry loads the checked-in dev issuer file with its JWKS URL
// pointed at srv. The file itself stays the source of truth for the deployment
// id and issuer shape; only the port differs per test.
func appTestRegistry(t *testing.T, srv *httptest.Server) *appauth.Registry {
	t.Helper()
	path := filepath.Join("..", "..", "deploy", "dev", "issuers.yaml")
	raw, err := os.ReadFile(path) // #nosec G304 -- the checked-in dev configuration.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	rewritten := strings.ReplaceAll(string(raw), "http://127.0.0.1:18095", srv.URL)
	dir := t.TempDir()
	temp := filepath.Join(dir, "issuers.yaml")
	if err := os.WriteFile(temp, []byte(rewritten), 0o600); err != nil { // #nosec G703 -- temp is under t.TempDir().

		t.Fatalf("write registry fixture: %v", err)
	}
	reg, err := appauth.LoadIssuers(temp, false)
	if err != nil {
		t.Fatalf("LoadIssuers: %v", err)
	}
	return reg
}

// TestDevSettingsAndMessage proves the dev issuer signs the two objects App
// signs in App's shape: a settings document accepted by CreateThread and a
// message token accepted by SendMessage. Both verify through the same registry
// entry the development gateway loads.
func TestDevSettingsAndMessage(t *testing.T) {
	t.Parallel()
	srv, cfg := startDevIssuer(t)
	reg := appTestRegistry(t, srv)

	status, raw := postJSON(t, srv, "/settings", `{
		"thread":"app-thread-1","tenant":"t1","space":"s1","owner":"u1",
		"ctx":{"flowdoc":"CANARY-OBS-test"}
	}`)
	if status != http.StatusOK {
		t.Fatalf("POST /settings status = %d: %s", status, raw)
	}
	var signed settingsResponse
	if err := json.Unmarshal(raw, &signed); err != nil {
		t.Fatalf("decode settings answer: %v", err)
	}
	if signed.Settings == "" || signed.SettingsVersion != 1 {
		t.Fatalf("settings answer = %+v, want a document at version 1", signed)
	}

	settings, err := reg.VerifySettings(context.Background(), signed.Settings, time.Now())
	if err != nil {
		t.Fatalf("VerifySettings: %v", err)
	}
	if settings.Iss != cfg.Issuer || settings.Aud != cfg.DeploymentID {
		t.Errorf("iss/aud = %q/%q, want %q/%q", settings.Iss, settings.Aud, cfg.Issuer, cfg.DeploymentID)
	}
	if settings.Thread != "app-thread-1" || settings.Tenant != "t1" || settings.Space != "s1" || settings.Owner != "u1" {
		t.Errorf("settings identity = %+v, want app-thread-1/t1/s1/u1", settings)
	}
	if settings.Ceiling.Level != "internal" || len(settings.Ceiling.Compartments) != 0 {
		t.Errorf("ceiling = %+v, want internal with no compartments", settings.Ceiling)
	}
	if settings.Ctx["flowdoc"] != "CANARY-OBS-test" {
		t.Errorf("ctx = %v, want flowdoc=CANARY-OBS-test", settings.Ctx)
	}
	if settings.Limits.ModelCalls == 0 || settings.Limits.Seconds == 0 ||
		settings.Limits.MaxRunSeconds < settings.Limits.Seconds {
		t.Errorf("limits = %+v, want a usable run limit", settings.Limits)
	}

	messageDigest := "sha256:" + strings.Repeat("a", 64)
	status, raw = postJSON(t, srv, "/message", `{
		"user":"u1","tenant":"t1","space":"s1","thread":"app-thread-1","settings_version":1,"messages":"`+messageDigest+`"
	}`)
	if status != http.StatusOK {
		t.Fatalf("POST /message status = %d: %s", status, raw)
	}
	var message tokenResponse
	if err := json.Unmarshal(raw, &message); err != nil {
		t.Fatalf("decode message answer: %v", err)
	}

	now := time.Now()
	replay := authn.NewMemoryReplayCache()
	token, err := reg.VerifyMessage(context.Background(), message.Token, now, replay)
	if err != nil {
		t.Fatalf("VerifyMessage: %v", err)
	}
	if token.Iss != cfg.Issuer || token.Sub != "u1" || token.Tenant != "t1" ||
		token.Thread != "app-thread-1" || token.SettingsVersion != 1 || token.Messages != messageDigest {
		t.Errorf("message claims = %+v, want u1/t1/app-thread-1 at version 1 with %q", token, messageDigest)
	}
	if lifetime := time.Unix(token.EXP, 0).Sub(time.Unix(token.IAT, 0)); lifetime != 900*time.Second {
		t.Errorf("message lifetime = %v, want 900s", lifetime)
	}
	if token.JTI == "" || token.Inputs != "" || token.Agent != "" || token.Grant != "" {
		t.Errorf("unexpected optional claims: %+v", token)
	}

	// A message token is one-use: the registry refuses the replay.
	if _, err := reg.VerifyMessage(context.Background(), message.Token, now, replay); err == nil {
		t.Error("the same message token was accepted twice")
	}
}

// TestDevIssuerSignsMessages proves POST /message signs the required messages
// claim and validates its digest shape.
func TestDevIssuerSignsMessages(t *testing.T) {
	t.Parallel()
	srv, cfg := startDevIssuer(t)
	reg := appTestRegistry(t, srv)
	messages := "sha256:" + strings.Repeat("a", 64)
	outputs := "sha256:" + strings.Repeat("b", 64)

	status, raw := postJSON(t, srv, "/message", `{
		"user":"u1","tenant":"t1","space":"s1","thread":"app-thread-1","settings_version":1,"messages":"`+messages+`","outputs":"`+outputs+`"
	}`)
	if status != http.StatusOK {
		t.Fatalf("POST /message status = %d: %s", status, raw)
	}
	var message tokenResponse
	if err := json.Unmarshal(raw, &message); err != nil {
		t.Fatalf("decode message answer: %v", err)
	}
	now := time.Now()
	token, err := reg.VerifyMessage(context.Background(), message.Token, now, authn.NewMemoryReplayCache())
	if err != nil {
		t.Fatalf("VerifyMessage: %v", err)
	}
	if token.Iss != cfg.Issuer || token.Messages != messages || token.Outputs != outputs {
		t.Errorf("message claims = %+v, want iss %q, messages %q and outputs %q", token, cfg.Issuer, messages, outputs)
	}
}

// TestDevIssuerRefusesBadAppRequests proves the two signing endpoints validate
// every identifier they put in a signed object before signing it.
func TestDevIssuerRefusesBadAppRequests(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)

	cases := []struct{ path, body string }{
		{path: "/settings", body: `{"thread":"","tenant":"t1","space":"s1","owner":"u1"}`},
		{path: "/settings", body: `{"thread":"a/b","tenant":"t1","space":"s1","owner":"u1"}`},
		{path: "/settings", body: `{"thread":"th1","tenant":"t*","space":"s1","owner":"u1"}`},
		{path: "/settings", body: `{"thread":"th1","tenant":"t1","space":"s1","owner":"u 1"}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"a/b","settings_version":1,"messages":"sha256:` + strings.Repeat("a", 64) + `"}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":0,"messages":"sha256:` + strings.Repeat("a", 64) + `"}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":9007199254740992,"messages":"sha256:` + strings.Repeat("a", 64) + `"}`},
		{path: "/settings", body: `{"thread":"th1","tenant":"t1","space":"s1","owner":"u1","settings_version":9007199254740992}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":1,"messages":"sha256:` + strings.Repeat("a", 64) + `","inputs":"not-a-digest"}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":1}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":1,"messages":"not-a-digest"}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":1,"messages":"sha256:` + strings.Repeat("a", 64) + `","outputs":"not-a-digest"}`},
		{path: "/message", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","settings_version":1,"messages":"sha256:` + strings.Repeat("a", 64) + `","history":"sha256:` + strings.Repeat("a", 64) + `"}`},
	}
	for _, tc := range cases {
		status, raw := postJSON(t, srv, tc.path, tc.body)
		if status != http.StatusBadRequest {
			t.Errorf("POST %s %s = %d: %s, want 400", tc.path, tc.body, status, raw)
		}
	}
}

// TestDevRefusedInProduction proves the checked-in dev issuer entry is dev
// only: a production registry refuses it before it can trust a signature.
func TestDevRefusedInProduction(t *testing.T) {
	t.Parallel()
	path := filepath.Join("..", "..", "deploy", "dev", "issuers.yaml")
	if _, err := appauth.LoadIssuers(path, true); !errors.Is(err, appauth.ErrRefused) {
		t.Fatalf("LoadIssuers(production) = %v, want %v", err, appauth.ErrRefused)
	}
}
