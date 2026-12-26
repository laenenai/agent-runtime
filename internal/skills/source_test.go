package skills_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"filippo.io/age"

	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// testBundle writes a skill tree and returns its gzip-compressed canonical
// tarball and the canonical hash of its contents.
func testBundle(t *testing.T, files map[string]string) (bundle []byte, hash string) {
	t.Helper()
	dir := t.TempDir()
	for name, content := range files {
		path := filepath.Join(dir, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatalf("mkdir: %v", err)
		}
		if err := os.WriteFile(path, []byte(content), 0o644); err != nil { // #nosec G306 -- test data.
			t.Fatalf("write %s: %v", name, err)
		}
	}
	hashed, err := skillhash.FromDir(os.DirFS(dir))
	if err != nil {
		t.Fatalf("FromDir: %v", err)
	}
	var buf bytes.Buffer
	if err := skills.WriteBundle(&buf, os.DirFS(dir)); err != nil {
		t.Fatalf("WriteBundle: %v", err)
	}
	return buf.Bytes(), hashed.Hash
}

func skillFiles(name string) map[string]string {
	return map[string]string{
		"SKILL.md":       "---\nname: " + name + "\ndescription: Demonstrate.\n---\nDo it.\n",
		"scripts/run.py": "print('ok')\n",
	}
}

func mustCache(t *testing.T) *skills.Cache {
	t.Helper()
	cache, err := skills.NewCache(t.TempDir(), 64<<20)
	if err != nil {
		t.Fatalf("NewCache: %v", err)
	}
	return cache
}

// bundleServer serves one fixed body and counts requests.
func bundleServer(t *testing.T, body []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Content-Type", "application/gzip")
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

func hostOf(t *testing.T, rawURL string) string {
	t.Helper()
	u, err := url.Parse(rawURL)
	if err != nil {
		t.Fatalf("parse %q: %v", rawURL, err)
	}
	return u.Hostname()
}

func newSignedSource(t *testing.T, hosts []string, cache *skills.Cache, logw *bytes.Buffer) *skills.SignedURLSource {
	t.Helper()
	var logger *slog.Logger
	if logw != nil {
		logger = slog.New(slog.NewTextHandler(logw, &slog.HandlerOptions{Level: slog.LevelDebug}))
	}
	return skills.NewSignedURLSource(skills.SourceConfig{
		AllowedHosts: hosts,
		Cache:        cache,
		Logger:       logger,
	})
}

func refFor(name, hash, rawURL string) authn.SkillRef {
	return authn.SkillRef{Name: name, Hash: hash, URL: rawURL}
}

// TestSourceRejectsInvalidRef proves a skill name that could escape
// SKILLS_DIR or a cache name that is not a canonical hash never reaches a path.
func TestSourceRejectsInvalidRef(t *testing.T) {
	t.Parallel()

	hash := "sha256:" + strings.Repeat("a", 64)
	dirSource := skills.NewDirSource(t.TempDir())
	for _, name := range []string{"../escape", "..", "a/b", "", "a.b"} {
		if _, err := dirSource.Fetch(context.Background(), testTenant, refFor(name, hash, "")); !errors.Is(err, skills.ErrInvalidRef) {
			t.Errorf("DirSource.Fetch(%q) error = %v, want ErrInvalidRef", name, err)
		}
	}

	urlSource := newSignedSource(t, []string{"skills.example"}, mustCache(t), nil)
	for _, badHash := range []string{"", "sha256:", "sha256:" + strings.Repeat("A", 64), "sha256:" + strings.Repeat("a", 63), "../../" + hash} {
		if _, err := urlSource.Fetch(context.Background(), testTenant, refFor("demo", badHash, "https://skills.example/demo.tar.gz")); !errors.Is(err, skills.ErrInvalidHash) {
			t.Errorf("SignedURLSource.Fetch(hash %q) error = %v, want ErrInvalidHash", badHash, err)
		}
	}
}

// TestEncryptedSkillBundleDecrypted proves a bundle the app encrypted to the
// runtime's age recipient is opened before hash verification: the canonical
// hash the run token approved is of the plaintext bundle.
func TestEncryptedSkillBundleDecrypted(t *testing.T) {
	t.Parallel()
	bundle, hash := testBundle(t, skillFiles("encrypted-skill"))
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	recipient, err := age.ParseX25519Recipient(agex.Recipient(identity)) //nolint:staticcheck // X25519 is the design's recipient format (§13a).
	if err != nil {
		t.Fatalf("parse recipient: %v", err)
	}
	var ciphertext bytes.Buffer
	w, err := age.Encrypt(&ciphertext, recipient)
	if err != nil {
		t.Fatalf("encrypt: %v", err)
	}
	if _, err := w.Write(bundle); err != nil {
		t.Fatalf("encrypt write: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("encrypt close: %v", err)
	}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(ciphertext.Bytes())
	}))
	t.Cleanup(srv.Close)
	cache := mustCache(t)
	source := skills.NewSignedURLSource(skills.SourceConfig{
		AllowedHosts: []string{"127.0.0.1"},
		Cache:        cache,
		Decrypt: func(data []byte) ([]byte, error) {
			return agex.DecryptIfEncrypted(data, identity)
		},
	})
	fsys, err := source.Fetch(context.Background(), testTenant, authn.SkillRef{
		Name: "encrypted-skill",
		Hash: hash,
		URL:  srv.URL + "/bundle.tar.gz",
	})
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	document, err := fs.ReadFile(fsys, "SKILL.md")
	if err != nil {
		t.Fatalf("read SKILL.md: %v", err)
	}
	if !strings.Contains(string(document), "encrypted-skill") {
		t.Errorf("SKILL.md = %q, want the decrypted bundle", document)
	}
}

// TestHashMismatchRefused proves a bundle whose content does not hash to the
// approved version is refused, and that the warning is a fixed message with no
// URL, skill name or hash.
func TestHashMismatchRefused(t *testing.T) {
	t.Parallel()

	bundle, bundleHash := testBundle(t, skillFiles("demo"))
	srv, _ := bundleServer(t, bundle)
	wrong := "sha256:" + strings.Repeat("0", 64)
	url := srv.URL + "/demo.tar.gz?sig=top-secret"

	var logs bytes.Buffer
	src := newSignedSource(t, []string{hostOf(t, srv.URL)}, mustCache(t), &logs)
	_, err := src.Fetch(context.Background(), testTenant, refFor("demo", wrong, url))
	if !errors.Is(err, skills.ErrHashMismatch) {
		t.Fatalf("Fetch error = %v, want ErrHashMismatch", err)
	}
	for _, got := range []string{err.Error(), logs.String()} {
		for _, forbidden := range []string{"sig=", "top-secret", url} {
			if strings.Contains(got, forbidden) {
				t.Errorf("a rendering leaked the URL (%q): %s", forbidden, got)
			}
		}
	}
	// Kin review I7 (R3 Task 15): the warning is a fixed message. It names
	// neither the skill nor a hash; the record's correlation id ties it to its
	// run.
	if !strings.Contains(logs.String(), "skills: bundle does not match its approved version") {
		t.Errorf("no fixed hash-mismatch warning: %s", logs.String())
	}
	for _, forbidden := range []string{`"demo"`, "skill=demo", strings.TrimPrefix(wrong, "sha256:"), strings.TrimPrefix(bundleHash, "sha256:")} {
		if strings.Contains(logs.String(), forbidden) {
			t.Errorf("warning carries %q: %s", forbidden, logs.String())
		}
	}
}

// TestBundleTraversalRejected proves extraction refuses absolute paths, parent
// traversal and links instead of writing them below the temporary directory.
func TestBundleTraversalRejected(t *testing.T) {
	t.Parallel()

	cases := map[string]struct {
		header tar.Header
		body   string
	}{
		"parent traversal": {
			header: tar.Header{Name: "../escape.txt", Mode: 0o644, Typeflag: tar.TypeReg},
			body:   "escaped",
		},
		"nested traversal": {
			header: tar.Header{Name: "scripts/../../escape.txt", Mode: 0o644, Typeflag: tar.TypeReg},
			body:   "escaped",
		},
		"absolute path": {
			header: tar.Header{Name: "/tmp/escape.txt", Mode: 0o644, Typeflag: tar.TypeReg},
			body:   "escaped",
		},
		"symlink": {
			header: tar.Header{Name: "link", Linkname: "/etc/passwd", Mode: 0o777, Typeflag: tar.TypeSymlink},
		},
		"hardlink": {
			header: tar.Header{Name: "link", Linkname: "../../etc/passwd", Mode: 0o644, Typeflag: tar.TypeLink},
		},
	}
	for name, tc := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			bundle := craftTarGz(t, tc.header, tc.body)
			srv, _ := bundleServer(t, bundle)
			src := newSignedSource(t, []string{hostOf(t, srv.URL)}, mustCache(t), nil)
			_, err := src.Fetch(context.Background(), testTenant, refFor("demo", "sha256:"+strings.Repeat("0", 64), srv.URL+"/demo.tar.gz"))
			if !errors.Is(err, skills.ErrUnsafeBundle) {
				t.Fatalf("Fetch error = %v, want ErrUnsafeBundle", err)
			}
		})
	}
}

// TestRedirectRefused proves a signed URL cannot redirect the fetch to a host
// the allowlist did not approve.
func TestRedirectRefused(t *testing.T) {
	t.Parallel()

	target, targetHits := bundleServer(t, []byte("not a bundle"))
	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/stolen", http.StatusFound)
	}))
	t.Cleanup(redirector.Close)

	src := newSignedSource(t, []string{hostOf(t, redirector.URL)}, mustCache(t), nil)
	_, err := src.Fetch(context.Background(), testTenant, refFor("demo", "sha256:"+strings.Repeat("0", 64), redirector.URL+"/bundle.tar.gz"))
	if !errors.Is(err, skills.ErrRedirect) {
		t.Fatalf("Fetch error = %v, want ErrRedirect", err)
	}
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("the redirect target was fetched %d times, want 0", got)
	}
}

// TestHostNotAllowed proves the URL host is checked before any request is made.
func TestHostNotAllowed(t *testing.T) {
	t.Parallel()

	srv, hits := bundleServer(t, []byte("body"))
	src := newSignedSource(t, []string{"skills.example"}, mustCache(t), nil)
	_, err := src.Fetch(context.Background(), testTenant, refFor("demo", "sha256:"+strings.Repeat("0", 64), srv.URL+"/demo.tar.gz"))
	if !errors.Is(err, skills.ErrHostNotAllowed) {
		t.Fatalf("Fetch error = %v, want ErrHostNotAllowed", err)
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("the server was fetched %d times, want 0", got)
	}
}

// TestCacheHitSkipsFetch proves a verified bundle is served from the cache by
// hash, so a later turn neither downloads again nor needs the URL to work.
func TestCacheHitSkipsFetch(t *testing.T) {
	t.Parallel()

	bundle, hash := testBundle(t, skillFiles("demo"))
	srv, hits := bundleServer(t, bundle)
	cache := mustCache(t)
	src := newSignedSource(t, []string{hostOf(t, srv.URL)}, cache, nil)

	first, err := src.Fetch(context.Background(), testTenant, refFor("demo", hash, srv.URL+"/demo.tar.gz"))
	if err != nil {
		t.Fatalf("first Fetch: %v", err)
	}
	data, err := fs.ReadFile(first, "SKILL.md")
	if err != nil || !strings.Contains(string(data), "name: demo") {
		t.Fatalf("first Fetch returned the wrong bundle: %v", err)
	}

	// The second URL is deliberately on a host the allowlist refuses: the
	// cache is consulted before the URL, so no request may be made.
	second, err := src.Fetch(context.Background(), testTenant, refFor("demo", hash, "https://not-allowed.example/demo.tar.gz?sig=x"))
	if err != nil {
		t.Fatalf("second Fetch (cache): %v", err)
	}
	if _, err := fs.Stat(second, "SKILL.md"); err != nil {
		t.Errorf("cached bundle lost SKILL.md: %v", err)
	}
	if got := hits.Load(); got != 1 {
		t.Fatalf("server fetched %d times, want 1", got)
	}
}

// TestURLNeverLogged proves the signed URL, and in particular its query, never
// reaches a log line, also on the hash-mismatch path that logs at WARN. The
// source publishes no run events; this test also asserts the error value a
// caller might put in one carries no URL.
func TestURLNeverLogged(t *testing.T) {
	t.Parallel()

	bundle, hash := testBundle(t, skillFiles("demo"))
	srv, _ := bundleServer(t, bundle)
	secret := "X-Amz-Credential=top-secret&X-Amz-Signature=also-secret" //nolint:gosec // a fake signature in a test URL, not a credential.

	var logs bytes.Buffer
	src := newSignedSource(t, []string{hostOf(t, srv.URL)}, mustCache(t), &logs)

	if _, err := src.Fetch(context.Background(), testTenant, refFor("demo", hash, srv.URL+"/demo.tar.gz?"+secret)); err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if _, err := src.Fetch(context.Background(), testTenant, refFor("demo", "sha256:"+strings.Repeat("1", 64), srv.URL+"/demo.tar.gz?"+secret)); !errors.Is(err, skills.ErrHashMismatch) {
		t.Fatalf("mismatch Fetch error = %v", err)
	}

	for _, rendered := range []string{logs.String()} {
		for _, forbidden := range []string{"top-secret", "also-secret", "X-Amz-Credential", "X-Amz-Signature", "?"} {
			if strings.Contains(rendered, forbidden) {
				t.Errorf("a log line leaked the URL (%q): %s", forbidden, rendered)
			}
		}
	}
}

// craftTarGz builds a one-entry gzip-compressed tar for the extraction tests.
func craftTarGz(t *testing.T, header tar.Header, body string) []byte {
	t.Helper()
	header.Size = int64(len(body))
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	if err := tw.WriteHeader(&header); err != nil {
		t.Fatalf("write tar header: %v", err)
	}
	if body != "" {
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatalf("write tar body: %v", err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatalf("close tar: %v", err)
	}
	if err := gz.Close(); err != nil {
		t.Fatalf("close gzip: %v", err)
	}
	return buf.Bytes()
}

// testTenant is the verified tenant key the source tests fetch for. Sources
// without per-tenant state ignore it.
var testTenant = tenancy.KeyFor("https://issuer.test", "t1")
