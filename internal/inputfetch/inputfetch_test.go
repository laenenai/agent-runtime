package inputfetch_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

const (
	testThread = "th1"
	testPrefix = "uploads/th1/"
)

// testTenant is the tenant key every workspace address in these tests uses.
var testTenant = tenancy.KeyFor("https://issuer.test", "t1")

// testWorkspace opens a sealed store over a fresh in-process JetStream.
func testWorkspace(t *testing.T) (context.Context, *natsx.SealedStore) {
	t.Helper()
	_, js := testenv.NATS(t)
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	t.Cleanup(cancel)
	store, err := natsx.WorkspaceBucket(ctx, js, testTenant, testenv.Keys(t))
	if err != nil {
		t.Fatalf("workspace bucket: %v", err)
	}
	return ctx, store
}

// fetchConfig allows the loopback host httptest uses and keeps limits small
// enough that one test cannot spend long on a body it is about to refuse.
func fetchConfig() inputfetch.Config {
	return inputfetch.Config{
		AllowedHosts:  []string{"127.0.0.1"},
		AllowPrivate:  true,
		MaxFiles:      20,
		MaxBytes:      1 << 20,
		MaxTotalBytes: 8 << 20,
		Timeout:       10 * time.Second,
	}
}

// readStored reads one stored object and fails the test on any decryption or
// close error, so a corrupt object cannot look like an empty one.
func readStored(ctx context.Context, t *testing.T, store *natsx.SealedStore, key string) []byte {
	t.Helper()
	rc, err := store.Get(ctx, testTenant, testThread, key)
	if err != nil {
		t.Fatalf("get %q: %v", key, err)
	}
	data, rerr := io.ReadAll(rc)
	cerr := rc.Close()
	if rerr != nil {
		t.Fatalf("read %q: %v", key, rerr)
	}
	if cerr != nil {
		t.Fatalf("close %q: %v", key, cerr)
	}
	return data
}

// objectsUnder lists the objects under prefix. A failed intake must leave none.
func objectsUnder(ctx context.Context, t *testing.T, store *natsx.SealedStore, prefix string) []natsx.ObjectInfo {
	t.Helper()
	infos, err := store.List(ctx, testTenant)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	var out []natsx.ObjectInfo
	for _, info := range infos {
		if strings.HasPrefix(info.Name, prefix) {
			out = append(out, info)
		}
	}
	return out
}

// wantKind asserts that err is the package's typed error with the given kind.
func wantKind(t *testing.T, err error, kind inputfetch.Kind) *inputfetch.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want kind %v", kind)
	}
	var typed *inputfetch.Error
	if !errors.As(err, &typed) {
		t.Fatalf("error = %v (%T), want *inputfetch.Error", err, err)
	}
	if typed.Kind != kind {
		t.Fatalf("error = %v, kind = %v, want %v", err, typed.Kind, kind)
	}
	return typed
}

// TestValidateRefusesHostTricks is the allowlist boundary: only an exact host
// name is accepted, so userinfo, another host, another scheme, an IP literal,
// a bad name, a duplicate, a bad hash and too many files are all refused
// without a single request.
func TestValidateRefusesHostTricks(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	f := inputfetch.New(inputfetch.Config{AllowedHosts: []string{"s3.example"}})
	valid := func(name string) inputfetch.File {
		return inputfetch.File{Name: name, URL: "https://s3.example/x"}
	}

	refused := []struct {
		name  string
		files []inputfetch.File
	}{
		{"userinfo", []inputfetch.File{{Name: "a.pdf", URL: "https://s3.example@evil.example/x"}}},
		{"another host", []inputfetch.File{{Name: "a.pdf", URL: "https://evil.example/x"}}},
		{"ip literal", []inputfetch.File{{Name: "a.pdf", URL: "https://93.184.216.34/x"}}},
		{"counting server host", []inputfetch.File{{Name: "a.pdf", URL: server.URL + "/p1"}}},
		{"ftp", []inputfetch.File{{Name: "a.pdf", URL: "ftp://s3.example/x"}}},
		{"http without private", []inputfetch.File{{Name: "a.pdf", URL: "http://s3.example/x"}}},
		{"traversal name", []inputfetch.File{{Name: "../x", URL: "https://s3.example/x"}}},
		{"bad sha256", []inputfetch.File{{Name: "a.pdf", URL: "https://s3.example/x", SHA256: "zz"}}},
		{"duplicate names", []inputfetch.File{valid("a.pdf"), valid("a.pdf")}},
		{"too many files", manyFiles()},
	}
	for _, tt := range refused {
		t.Run(tt.name, func(t *testing.T) {
			_ = wantKindAny(t, f.Validate(tt.files), inputfetch.KindHostNotAllowed, inputfetch.KindInvalid)
		})
	}
	if got := hits.Load(); got != 0 {
		t.Fatalf("validation made %d requests, want 0", got)
	}

	if err := f.Validate([]inputfetch.File{{Name: "a.pdf", URL: "https://S3.EXAMPLE./x"}}); err != nil {
		t.Errorf("uppercase host with a trailing dot was refused: %v", err)
	}
	if err := f.Validate([]inputfetch.File{{Name: "a.pdf", URL: "https://s3.example:9443/x"}}); err != nil {
		t.Errorf("a port variant of an allowed host was refused: %v", err)
	}
}

// wantKindAny accepts either of two kinds, for cases the spec deliberately
// lets the builder classify as invalid or host-not-allowed.
func wantKindAny(t *testing.T, err error, kinds ...inputfetch.Kind) *inputfetch.Error {
	t.Helper()
	if err == nil {
		t.Fatalf("error = nil, want one of %v", kinds)
	}
	var typed *inputfetch.Error
	if !errors.As(err, &typed) {
		t.Fatalf("error = %v (%T), want *inputfetch.Error", err, err)
	}
	for _, kind := range kinds {
		if typed.Kind == kind {
			return typed
		}
	}
	t.Fatalf("error = %v, kind = %v, want one of %v", err, typed.Kind, kinds)
	return nil
}

// manyFiles returns one more than the default file limit, each valid on its
// own, so the count check is what must refuse the request.
func manyFiles() []inputfetch.File {
	files := make([]inputfetch.File, 21)
	for i := range files {
		files[i] = inputfetch.File{Name: fmt.Sprintf("f%d.pdf", i), URL: "https://s3.example/x"}
	}
	return files
}

// TestFetchRefusesLoopbackWithoutDevMode pins the non-development policy: an
// allowlisted loopback host is still refused by the dialer, so the allowlist
// alone can never turn production into an SSRF path to the runtime's own
// process. Zero requests reach the server.
func TestFetchRefusesLoopbackWithoutDevMode(t *testing.T) {
	t.Parallel()

	var hits atomic.Int32
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer server.Close()

	ctx, store := testWorkspace(t)
	f := inputfetch.New(inputfetch.Config{AllowedHosts: []string{"127.0.0.1"}})
	file := inputfetch.File{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=loopback"}
	_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
	_ = wantKindAny(t, err, inputfetch.KindUnavailable, inputfetch.KindHostNotAllowed)
	if got := hits.Load(); got != 0 {
		t.Fatalf("the loopback server received %d requests, want 0", got)
	}
	if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
		t.Fatalf("objects = %v, want none", got)
	}
}

// TestInputRedirectRefused pins the no-redirect rule: a 302 is a refusal, and
// the target is never contacted.
func TestInputRedirectRefused(t *testing.T) {
	t.Parallel()
	ctx, store := testWorkspace(t)

	var targetHits atomic.Int32
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		targetHits.Add(1)
		w.WriteHeader(http.StatusOK)
	}))
	defer target.Close()

	redirector := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.URL+"/landing", http.StatusFound)
	}))
	defer redirector.Close()

	f := inputfetch.New(fetchConfig())
	file := inputfetch.File{Name: "a.pdf", URL: redirector.URL + "/a.pdf?SECRETMARKER=redirect"}
	_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
	_ = wantKind(t, err, inputfetch.KindRefused)
	if got := targetHits.Load(); got != 0 {
		t.Fatalf("the redirect target received %d requests, want 0", got)
	}
	if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
		t.Fatalf("objects = %v, want none", got)
	}
}

// TestInputTooLarge covers both halves of the limit: a Content-Length that is
// already too large is refused before the body, and a chunked body that grows
// past the limit is refused after the fact. Neither leaves an object.
func TestInputTooLarge(t *testing.T) {
	t.Parallel()

	t.Run("content length", func(t *testing.T) {
		t.Parallel()
		ctx, store := testWorkspace(t)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusOK)
		}))
		defer server.Close()

		cfg := fetchConfig()
		cfg.MaxBytes = 1 << 10
		f := inputfetch.New(cfg)
		file := inputfetch.File{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=length"}
		_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
		_ = wantKind(t, err, inputfetch.KindTooLarge)
		if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
			t.Fatalf("objects = %v, want none", got)
		}
	})

	t.Run("no content length", func(t *testing.T) {
		t.Parallel()
		ctx, store := testWorkspace(t)
		body := bytes.Repeat([]byte("x"), 4<<10)
		server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(http.StatusOK)
			w.(http.Flusher).Flush()
			_, _ = w.Write(body)
		}))
		defer server.Close()

		cfg := fetchConfig()
		cfg.MaxBytes = 1 << 10
		f := inputfetch.New(cfg)
		file := inputfetch.File{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=chunked"}
		_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
		_ = wantKind(t, err, inputfetch.KindTooLarge)
		if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
			t.Fatalf("objects = %v, want none", got)
		}
	})
}

// TestInputTotalTooLarge pins the request-wide budget: the first file fits, the
// second does not, and the first is deleted with it.
func TestInputTotalTooLarge(t *testing.T) {
	t.Parallel()
	ctx, store := testWorkspace(t)
	body := bytes.Repeat([]byte("y"), 2<<10)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer server.Close()

	cfg := fetchConfig()
	cfg.MaxTotalBytes = 3 << 10
	f := inputfetch.New(cfg)
	files := []inputfetch.File{
		{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=first"},
		{Name: "b.pdf", URL: server.URL + "/b.pdf?SECRETMARKER=second"},
	}
	_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, files)
	_ = wantKind(t, err, inputfetch.KindTooLarge)
	if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
		t.Fatalf("objects = %v, want the first file deleted too", got)
	}
}

// TestInputHashMismatchDeletesObject pins the optional content check: a body
// whose SHA-256 is not the one the caller named is deleted, not staged.
func TestInputHashMismatchDeletesObject(t *testing.T) {
	t.Parallel()
	ctx, store := testWorkspace(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte("correct body"))
	}))
	defer server.Close()

	f := inputfetch.New(fetchConfig())
	file := inputfetch.File{
		Name:   "a.pdf",
		URL:    server.URL + "/a.pdf?SECRETMARKER=hash",
		SHA256: strings.Repeat("0", 64),
	}
	_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
	typed := wantKind(t, err, inputfetch.KindHashMismatch)
	if !strings.Contains(typed.Error(), "content does not match sha256") {
		t.Fatalf("error = %q, want the sha256 mismatch message", typed)
	}
	if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
		t.Fatalf("objects = %v, want none", got)
	}
}

// TestInputFailureCleansUpEarlierFiles is partial failure: two files stored,
// the third refused, and nothing from this request is left behind.
func TestInputFailureCleansUpEarlierFiles(t *testing.T) {
	t.Parallel()
	ctx, store := testWorkspace(t)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/c.pdf" {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		_, _ = w.Write([]byte("a stored input"))
	}))
	defer server.Close()

	f := inputfetch.New(fetchConfig())
	files := []inputfetch.File{
		{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=one"},
		{Name: "b.pdf", URL: server.URL + "/b.pdf?SECRETMARKER=two"},
		{Name: "c.pdf", URL: server.URL + "/c.pdf?SECRETMARKER=three"},
	}
	_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, files)
	_ = wantKind(t, err, inputfetch.KindUnavailable)
	if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
		t.Fatalf("objects = %v, want every stored object deleted", got)
	}
}

// TestInputAgeEncryptedIsDecryptedAtIntake pins the streaming age boundary: the
// stored object is the plaintext, and ciphertext for another identity is
// refused as undecryptable rather than stored.
func TestInputAgeEncryptedIsDecryptedAtIntake(t *testing.T) {
	t.Parallel()
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	other, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate second identity: %v", err)
	}

	plaintext := []byte("plain text encrypted to the runtime")
	encrypted := encryptTo(t, identity, plaintext)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(encrypted)
	}))
	defer server.Close()

	t.Run("matching identity", func(t *testing.T) {
		ctx, store := testWorkspace(t)
		cfg := fetchConfig()
		cfg.Identity = identity
		f := inputfetch.New(cfg)
		file := inputfetch.File{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=age"}
		stored, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
		if err != nil {
			t.Fatalf("Fetch: %v", err)
		}
		if len(stored) != 1 {
			t.Fatalf("stored = %d, want 1", len(stored))
		}
		if got := readStored(ctx, t, store, stored[0].ObjectKey); !bytes.Equal(got, plaintext) {
			t.Fatalf("stored content is not the plaintext")
		}
		if stored[0].Size != int64(len(plaintext)) {
			t.Errorf("stored size = %d, want %d", stored[0].Size, len(plaintext))
		}
		want := sha256.Sum256(plaintext)
		if stored[0].SHA256 != hex.EncodeToString(want[:]) {
			t.Errorf("stored sha256 = %q, want the plaintext digest", stored[0].SHA256)
		}
	})

	t.Run("wrong identity", func(t *testing.T) {
		ctx, store := testWorkspace(t)
		cfg := fetchConfig()
		cfg.Identity = other
		f := inputfetch.New(cfg)
		file := inputfetch.File{Name: "a.pdf", URL: server.URL + "/a.pdf?SECRETMARKER=age"}
		_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file})
		_ = wantKind(t, err, inputfetch.KindUndecryptable)
		if got := objectsUnder(ctx, t, store, testPrefix); len(got) != 0 {
			t.Fatalf("objects = %v, want none", got)
		}
	})
}

// TestFetchErrorsCarryNoURL is Review Focus 1: every failure names the file and
// nothing else. The marker is in the query and the host and path are unique
// strings, so a wrapped *url.Error cannot pass unnoticed.
func TestFetchErrorsCarryNoURL(t *testing.T) {
	t.Parallel()
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	other, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate second identity: %v", err)
	}

	encrypted := encryptTo(t, other, []byte("not for this runtime"))
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/p1":
			w.WriteHeader(http.StatusForbidden)
		case "/p2":
			w.WriteHeader(http.StatusInternalServerError)
		case "/p3":
			w.Header().Set("Content-Length", "4096")
			w.WriteHeader(http.StatusOK)
		case "/p4":
			_, _ = w.Write([]byte("body"))
		case "/p5":
			_, _ = w.Write(encrypted)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer server.Close()

	ctx, store := testWorkspace(t)
	cfg := fetchConfig()
	cfg.Identity = identity
	cfg.MaxBytes = 1 << 10
	f := inputfetch.New(cfg)

	cases := []struct {
		name string
		file inputfetch.File
	}{
		{"refused", inputfetch.File{Name: "a.pdf", URL: server.URL + "/p1?SECRETMARKER=refused"}},
		{"unavailable", inputfetch.File{Name: "a.pdf", URL: server.URL + "/p2?SECRETMARKER=unavailable"}},
		{"too large", inputfetch.File{Name: "a.pdf", URL: server.URL + "/p3?SECRETMARKER=size"}},
		{"hash mismatch", inputfetch.File{Name: "a.pdf", URL: server.URL + "/p4?SECRETMARKER=hash", SHA256: strings.Repeat("0", 64)}},
		{"undecryptable", inputfetch.File{Name: "a.pdf", URL: server.URL + "/p5?SECRETMARKER=age"}},
	}
	for _, tt := range cases {
		t.Run(tt.name, func(t *testing.T) {
			_, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{tt.file})
			if err == nil {
				t.Fatal("Fetch succeeded, want an error")
			}
			rendered := []string{err.Error(), fmt.Sprintf("%+v", err)}
			for _, text := range rendered {
				for _, secret := range []string{"127.0.0.1", "SECRETMARKER", tt.file.URL[len(server.URL):strings.Index(tt.file.URL, "?")]} {
					if strings.Contains(text, secret) {
						t.Errorf("rendered error %q contains %q", text, secret)
					}
				}
			}
		})
	}

	_, err = f.Fetch(ctx, store, testTenant, testThread, testPrefix,
		[]inputfetch.File{{Name: "a.pdf", URL: "https://evil.example/p9?SECRETMARKER=invalid"}})
	if err == nil {
		t.Fatal("a host outside the allowlist was fetched")
	}
	for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err)} {
		for _, secret := range []string{"evil.example", "SECRETMARKER", "/p9"} {
			if strings.Contains(text, secret) {
				t.Errorf("rendered validation error %q contains %q", text, secret)
			}
		}
	}
}

// TestNoPlaintextOnDiskForInputs pins the one-pass rule: fetching a body with a
// unique marker leaves no file under TMPDIR containing it.
func TestNoPlaintextOnDiskForInputs(t *testing.T) {
	ctx, store := testWorkspace(t)
	dir := t.TempDir()
	t.Setenv("TMPDIR", dir)

	const marker = "PLAINMARKER-inputfetch-0123456789"
	body := bytes.Repeat([]byte(marker), 64)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	defer server.Close()

	f := inputfetch.New(fetchConfig())
	file := inputfetch.File{Name: "a.txt", URL: server.URL + "/a.txt"}
	if _, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, []inputfetch.File{file}); err != nil {
		t.Fatalf("Fetch: %v", err)
	}

	err := filepath.WalkDir(dir, func(path string, d os.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path) //nolint:gosec // the path comes from the test's own TMPDIR.
		if err != nil {
			return err
		}
		if bytes.Contains(data, []byte(marker)) {
			t.Errorf("plaintext marker found on disk in %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("walk TMPDIR: %v", err)
	}
}

// TestConfigFromEnv pins the documented defaults and the fail-closed parse: a
// malformed limit is a startup error, never a silent fallback.
func TestConfigFromEnv(t *testing.T) {
	for _, name := range []string{
		"INPUT_URL_HOSTS", "INPUT_ALLOW_PRIVATE", "INPUT_MAX_FILES", "INPUT_MAX_BYTES",
		"INPUT_MAX_TOTAL_BYTES", "INPUT_FETCH_TIMEOUT",
	} {
		t.Setenv(name, "")
	}
	cfg, err := inputfetch.ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if cfg.MaxFiles != 20 || cfg.MaxBytes != 100<<20 || cfg.MaxTotalBytes != 500<<20 || cfg.Timeout != 2*time.Minute {
		t.Errorf("defaults = %+v, want the documented values", cfg)
	}
	if len(cfg.AllowedHosts) != 0 || cfg.AllowPrivate {
		t.Errorf("default allowlist = %v private=%v, want empty and false", cfg.AllowedHosts, cfg.AllowPrivate)
	}

	t.Setenv("INPUT_URL_HOSTS", "s3.example, S3.Example.")
	t.Setenv("INPUT_ALLOW_PRIVATE", "true")
	t.Setenv("INPUT_MAX_FILES", "3")
	t.Setenv("INPUT_MAX_BYTES", "1024")
	t.Setenv("INPUT_MAX_TOTAL_BYTES", "2048")
	t.Setenv("INPUT_FETCH_TIMEOUT", "30s")
	cfg, err = inputfetch.ConfigFromEnv()
	if err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	if len(cfg.AllowedHosts) != 2 || !cfg.AllowPrivate || cfg.MaxFiles != 3 ||
		cfg.MaxBytes != 1024 || cfg.MaxTotalBytes != 2048 || cfg.Timeout != 30*time.Second {
		t.Errorf("parsed config = %+v, want the values set", cfg)
	}

	t.Setenv("INPUT_MAX_FILES", "many")
	if _, err := inputfetch.ConfigFromEnv(); err == nil {
		t.Fatal("a malformed INPUT_MAX_FILES was accepted")
	}
	t.Setenv("INPUT_MAX_FILES", "3")
	t.Setenv("INPUT_ALLOW_PRIVATE", "maybe")
	if _, err := inputfetch.ConfigFromEnv(); err == nil {
		t.Fatal("a malformed INPUT_ALLOW_PRIVATE was accepted")
	}
}

// encryptTo wraps plaintext in an age v1 file addressed to identity.
func encryptTo(t *testing.T, identity *age.X25519Identity, plaintext []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	w, err := age.Encrypt(&buf, identity.Recipient())
	if err != nil {
		t.Fatalf("age encrypt: %v", err)
	}
	if _, err := w.Write(plaintext); err != nil {
		t.Fatalf("write plaintext: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close age writer: %v", err)
	}
	return buf.Bytes()
}

// TestInputAllowPrivateWarnsMetadataBlock proves that enabling INPUT_ALLOW_PRIVATE
// logs a start-up warning that it also lifts the metadata-address block.
func TestInputAllowPrivateWarnsMetadataBlock(t *testing.T) {
	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelWarn})))
	t.Cleanup(func() { slog.SetDefault(previous) })
	t.Setenv("INPUT_ALLOW_PRIVATE", "true")

	if _, err := inputfetch.ConfigFromEnv(); err != nil {
		t.Fatalf("ConfigFromEnv: %v", err)
	}
	text := logs.String()
	if !strings.Contains(text, "level=WARN") ||
		!strings.Contains(text, "INPUT_ALLOW_PRIVATE") ||
		!strings.Contains(text, "metadata") {
		t.Fatalf("log = %q, want a WARN naming INPUT_ALLOW_PRIVATE and the metadata-address block", text)
	}
}
