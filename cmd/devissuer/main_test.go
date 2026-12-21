package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"io/fs"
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
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// startDevIssuer builds the dev issuer on a temporary key and serves it.
func startDevIssuer(t *testing.T) (*httptest.Server, config) {
	t.Helper()
	cfg := config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		KeyFile:      filepath.Join(t.TempDir(), "devissuer.pem"),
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

// postToken asks the issuer for a run token. The response body is consumed and
// closed here, so no caller can leak it.
func postToken(t *testing.T, srv *httptest.Server, body string) (int, tokenResponse) {
	t.Helper()
	req, err := http.NewRequestWithContext(context.Background(), http.MethodPost,
		srv.URL+"/token", strings.NewReader(body))
	if err != nil {
		t.Fatalf("build POST /token: %v", err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := srv.Client().Do(req)
	if err != nil {
		t.Fatalf("POST /token: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	var got tokenResponse
	if res.StatusCode == http.StatusOK {
		if err := json.NewDecoder(res.Body).Decode(&got); err != nil {
			t.Fatalf("decode token response: %v", err)
		}
	}
	return res.StatusCode, got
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

// TestDevIssuerMintsAVerifiableToken is the reference implementation's contract:
// a token it issues carries every claim the runtime checks, lives no longer than
// the limit and has a jti, so the authn verifier accepts it exactly once.
func TestDevIssuerMintsAVerifiableToken(t *testing.T) {
	t.Parallel()
	srv, cfg := startDevIssuer(t)

	status, got := postToken(t, srv, `{
		"user":"u1","tenant":"t1","space":"s1","thread":"th1",
		"roles":["member","approver"],
		"skills":[{"name":"contract-review","hash":"sha256:abc","url":"https://skills.example/b?sig=x"}]
	}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	if got.Token == "" {
		t.Fatal("no token in the response")
	}

	verifier := authn.NewVerifier(
		srv.URL+"/.well-known/jwks.json",
		cfg.Issuer,
		authn.Audience,
		authn.NewMemoryReplayCache(),
	)
	claims, err := verifier.Verify(context.Background(), got.Token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if claims.Subject != "u1" || claims.Tenant != "t1" || claims.Space != "s1" || claims.Thread != "th1" {
		t.Errorf("claims = %+v, want u1/t1/s1/th1", claims)
	}
	if strings.Join(claims.Roles, ",") != "member,approver" {
		t.Errorf("roles = %v, want [member approver]", claims.Roles)
	}
	if len(claims.Skills) != 1 || claims.Skills[0].Name != "contract-review" {
		t.Errorf("skills = %v, want contract-review", claims.Skills)
	}
	if claims.JTI == "" {
		t.Error("jti is empty")
	}
	if lifetime := claims.ExpiresAt.Sub(claims.IssuedAt); lifetime > authn.MaxLifetime || lifetime <= 0 {
		t.Errorf("lifetime = %v, want within (0, %v]", lifetime, authn.MaxLifetime)
	}

	// One token, one use: presenting the same token again is a replay.
	if _, err := verifier.Verify(context.Background(), got.Token); err == nil {
		t.Fatal("the same token was accepted twice")
	}
}

// TestDevIssuerJWKS proves the key set is published and is a JSON key list.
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
	if len(set.Keys) != 2 {
		t.Fatalf("jwks = %+v, want the Ed25519 run-token key and the ES256 App key", set.Keys)
	}
	seen := make(map[string]bool, len(set.Keys))
	for _, key := range set.Keys {
		if key.Kid == "" {
			t.Errorf("a published key has no kid: %+v", key)
		}
		seen[key.Kty+"/"+key.Crv] = true
	}
	if !seen["OKP/Ed25519"] || !seen["EC/P-256"] {
		t.Fatalf("jwks = %+v, want OKP/Ed25519 and EC/P-256", set.Keys)
	}
}

// TestDevIssuerRejectsBadRequests proves a token request is refused when an
// identifier it would put in the claims is not one the runtime can carry.
func TestDevIssuerRejectsBadRequests(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)

	tests := []struct{ name, body string }{
		{name: "not JSON", body: `{`},
		{name: "no user", body: `{"tenant":"t1","space":"s1","thread":"th1"}`},
		{name: "no tenant", body: `{"user":"u1","space":"s1","thread":"th1"}`},
		{name: "no space", body: `{"user":"u1","tenant":"t1","thread":"th1"}`},
		{name: "no thread", body: `{"user":"u1","tenant":"t1","space":"s1"}`},
		{name: "tenant with a wildcard", body: `{"user":"u1","tenant":"t*","space":"s1","thread":"th1"}`},
		{name: "thread with a slash", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"a/b"}`},
		{name: "role with a space", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","roles":["a b"]}`},
		{name: "skill name with a dot", body: `{"user":"u1","tenant":"t1","space":"s1","thread":"th1","skills":[{"name":"a.b"}]}`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			status, got := postToken(t, srv, tt.body)
			if status != http.StatusBadRequest {
				t.Errorf("status = %d, want 400", status)
			}
			if got.Token != "" {
				t.Error("a refused request returned a token")
			}
		})
	}
}

// TestDevIssuerKeyFileIsPrivateAndStable proves the signing key survives a
// restart (so tokens already issued stay verifiable) and is readable only by
// its owner.
func TestDevIssuerKeyFileIsPrivateAndStable(t *testing.T) {
	t.Parallel()
	cfg := config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		KeyFile:      filepath.Join(t.TempDir(), "devissuer.pem"),
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
	}
	first, err := newDevIssuer(cfg)
	if err != nil {
		t.Fatalf("newDevIssuer: %v", err)
	}
	info, err := os.Stat(cfg.KeyFile)
	if err != nil {
		t.Fatalf("stat key file: %v", err)
	}
	if perm := info.Mode().Perm(); perm != 0o600 {
		t.Errorf("key file mode = %04o, want 0600", perm)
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
	if first.kid != second.kid {
		t.Errorf("key id changed across restarts: %q then %q", first.kid, second.kid)
	}
	if first.appKid != second.appKid {
		t.Errorf("App key id changed across restarts: %q then %q", first.appKid, second.appKid)
	}
}

// TestDevIssuerRefusesNonLoopback proves the server never listens beyond the
// loopback interface: it hands out tokens without authenticating anyone.
func TestDevIssuerRefusesNonLoopback(t *testing.T) {
	t.Parallel()
	cfg := config{
		Addr:         ":0",
		Issuer:       "https://dev.example",
		KeyFile:      filepath.Join(t.TempDir(), "devissuer.pem"),
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
	}
	err := run(context.Background(), cfg)
	if err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("run error = %v, want a loopback refusal", err)
	}
}

// TestDevIssuerAdvertisesSkillsFromDirectory proves --skills-from fills a
// token's skills with the bundle's canonical hash and a file:// URL the
// runtime's signed-URL source accepts.
func TestDevIssuerAdvertisesSkillsFromDirectory(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	skillDir := filepath.Join(root, "demo")
	if err := os.MkdirAll(filepath.Join(skillDir, "scripts"), 0o750); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte("---\nname: demo\ndescription: Demonstrate.\n---\nDo it.\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(skillDir, "scripts", "run.sh"), []byte("#!/bin/sh\necho hi\n"), 0o700); err != nil { //nolint:gosec // test data needs an executable bit.
		t.Fatal(err)
	}

	cfg := config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		KeyFile:      filepath.Join(t.TempDir(), "devissuer.pem"),
		ES256KeyFile: filepath.Join(t.TempDir(), "devissuer-es256.pem"),
		DeploymentID: "agent-runtime:dev",
		SkillsFrom:   root,
	}
	dev, err := newDevIssuer(cfg)
	if err != nil {
		t.Fatalf("newDevIssuer: %v", err)
	}
	t.Cleanup(dev.close)
	srv := httptest.NewServer(dev.handler())
	t.Cleanup(srv.Close)

	status, got := postToken(t, srv, `{"user":"u1","tenant":"t1","space":"s1","thread":"th1"}`)
	if status != http.StatusOK {
		t.Fatalf("status = %d, want 200", status)
	}
	verifier := authn.NewVerifier(
		srv.URL+"/.well-known/jwks.json",
		cfg.Issuer,
		authn.Audience,
		authn.NewMemoryReplayCache(),
	)
	claims, err := verifier.Verify(context.Background(), got.Token)
	if err != nil {
		t.Fatalf("Verify: %v", err)
	}
	if len(claims.Skills) != 1 {
		t.Fatalf("skills = %v, want one", claims.Skills)
	}
	ref := claims.Skills[0]
	if ref.Name != "demo" || !strings.HasPrefix(ref.Hash, "sha256:") || !strings.HasPrefix(ref.URL, "file://") {
		t.Fatalf("skill ref = %v, want demo with a sha256 hash and a file URL", ref)
	}

	cache, err := skills.NewCache(t.TempDir(), 16<<20)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	source := skills.NewSignedURLSource(skills.SourceConfig{
		AllowedHosts: []string{"file"},
		Cache:        cache,
	})
	fsys, err := source.Fetch(context.Background(), tenancy.KeyFor("https://issuer.test", "t1"), ref)
	if err != nil {
		t.Fatalf("Fetch advertised bundle: %v", err)
	}
	document, err := fs.ReadFile(fsys, "SKILL.md")
	if err != nil || !strings.Contains(string(document), "name: demo") {
		t.Fatalf("advertised bundle is not the skill: %v", err)
	}
}

// TestDevIssuerSkillsFromSeveralDirectories proves --skills-from takes a
// comma-separated list: every directory's skills are advertised, and a skill
// name in two directories is refused with both paths.
func TestDevIssuerSkillsFromSeveralDirectories(t *testing.T) {
	t.Parallel()

	write := func(dir, name string) string {
		skillDir := filepath.Join(dir, name)
		if err := os.MkdirAll(skillDir, 0o750); err != nil {
			t.Fatal(err)
		}
		document := "---\nname: " + name + "\ndescription: Demonstrate.\n---\nDo it.\n"
		if err := os.WriteFile(filepath.Join(skillDir, "SKILL.md"), []byte(document), 0o600); err != nil {
			t.Fatal(err)
		}
		return skillDir
	}
	first, second := t.TempDir(), t.TempDir()
	alpha := write(first, "alpha")
	write(second, "beta")

	refs, cleanup, err := loadAdvertisedSkills(first + "," + second)
	if err != nil {
		t.Fatalf("loadAdvertisedSkills: %v", err)
	}
	t.Cleanup(cleanup)
	if len(refs) != 2 || refs[0].Name != "alpha" || refs[1].Name != "beta" {
		t.Fatalf("advertised = %v, want alpha and beta", refs)
	}

	duplicate := write(t.TempDir(), "alpha")
	_, cleanup, err = loadAdvertisedSkills(first + "," + filepath.Dir(duplicate))
	if cleanup != nil {
		cleanup()
	}
	if err == nil || !strings.Contains(err.Error(), alpha) || !strings.Contains(err.Error(), duplicate) {
		t.Fatalf("duplicate error = %v, want both %s and %s", err, alpha, duplicate)
	}
}

// TestTokenResponseHasNoPrivateKey proves the HTTP surface never returns key
// material: only the token and its lifetime.
func TestTokenResponseHasNoPrivateKey(t *testing.T) {
	t.Parallel()
	srv, _ := startDevIssuer(t)
	_, got := postToken(t, srv, `{"user":"u1","tenant":"t1","space":"s1","thread":"th1"}`)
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
		KeyFile:      filepath.Join(t.TempDir(), "devissuer.pem"),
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

// TestIssuerExportPresigns proves POST /export presigns a GET link to an
// export delivered under one of this thread's grants, and refuses any key the
// grant template for that thread cannot produce.
func TestIssuerExportPresigns(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)
	dev, err := newDevIssuer(config{
		Addr:         "127.0.0.1:0",
		Issuer:       "https://dev.example",
		KeyFile:      filepath.Join(t.TempDir(), "devissuer.pem"),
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

	// Put an object where a grant for thread s-1 delivers exports.
	body := []byte("age-encryption.org/v1\nnot really ciphertext\n")
	const prefix = "dev/s-1/0123456789abcdef/"
	spool, err := os.CreateTemp(t.TempDir(), "export")
	if err != nil {
		t.Fatalf("CreateTemp: %v", err)
	}
	if _, err := spool.Write(body); err != nil {
		t.Fatalf("write spool: %v", err)
	}
	if err := dev.putObject(ctx, prefix, prefix+"report.pdf", "report.pdf", spool, int64(len(body))); err != nil {
		t.Fatalf("putObject: %v", err)
	}
	_ = spool.Close()

	post := func(thread, key string) (int, []byte) {
		t.Helper()
		raw, _ := json.Marshal(map[string]string{"thread": thread, "key": key})
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, srv.URL+"/export", bytes.NewReader(raw))
		if err != nil {
			t.Fatalf("build POST /export: %v", err)
		}
		res, err := srv.Client().Do(req)
		if err != nil {
			t.Fatalf("POST /export: %v", err)
		}
		out, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		return res.StatusCode, out
	}

	status, raw := post("s-1", prefix+"report.pdf")
	if status != http.StatusOK {
		t.Fatalf("POST /export status = %d: %s", status, raw)
	}
	var got struct {
		URL string `json:"url"`
	}
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("decode POST /export: %v", err)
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
		t.Fatal("GET the presigned export failed")
	}
	fetched, _ := io.ReadAll(getRes.Body)
	_ = getRes.Body.Close()
	if getRes.StatusCode != http.StatusOK || !bytes.Equal(fetched, body) {
		t.Fatalf("presigned GET = %d %q, want 200 %q", getRes.StatusCode, fetched, body)
	}

	for _, bad := range []struct{ thread, key string }{
		{"s-2", prefix + "report.pdf"},                   // another thread's export
		{"s-1", "inputs/0123456789abcdef/report.pdf"},    // not an export
		{"s-1", "dev/s-1/0123456789abcdef/../x/report"},  // traversal
		{"s-1", "dev/s-1/0123456789abcdef/a/report.pdf"}, // nested
		{"s-1", "dev/s-1/not-a-run-dir/report.pdf"},      // not a grant's run dir
		{"s-1", "dev/s-1/0123456789abcdef/"},             // no file name
		{"../s-1", prefix + "report.pdf"},                // invalid thread
	} {
		if status, _ := post(bad.thread, bad.key); status != http.StatusBadRequest {
			t.Errorf("thread %q key %q: status = %d, want 400", bad.thread, bad.key, status)
		}
	}
}
