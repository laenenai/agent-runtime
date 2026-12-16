package inputfetch_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/s3post"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestInputFromPresignedURL is the whole intake path against real SeaweedFS:
// two objects are uploaded, presigned, fetched, stored sealed, and read back
// byte-equal with the plaintext SHA-256.
func TestInputFromPresignedURL(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)
	cfg := s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}
	endpoint, err := url.Parse(sw.S3URL)
	if err != nil {
		t.Fatalf("parse SeaweedFS URL: %v", err)
	}

	pdf := make([]byte, 3<<20)
	if _, err := rand.Read(pdf); err != nil {
		t.Fatalf("random pdf bytes: %v", err)
	}
	text := []byte("small text input\n")

	for _, object := range []struct {
		name string
		body []byte
	}{
		{"a.pdf", pdf},
		{"b.txt", text},
	} {
		uploadInput(t, cfg, "inputs/t1/${filename}", object.name, object.body)
	}

	link := func(key string) string {
		t.Helper()
		link, err := s3post.PresignGet(cfg, key, 5*time.Minute, time.Now())
		if err != nil {
			t.Fatalf("PresignGet %q: %v", key, err)
		}
		return link
	}

	ctx, store := testWorkspace(t)
	f := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{endpoint.Hostname()},
		AllowPrivate: true,
		Timeout:      30 * time.Second,
	})
	files := []inputfetch.File{
		{Name: "a.pdf", URL: link("inputs/t1/a.pdf")},
		{Name: "b.txt", URL: link("inputs/t1/b.txt")},
	}
	stored, err := f.Fetch(ctx, store, testTenant, testThread, testPrefix, files)
	if err != nil {
		t.Fatalf("Fetch: %v", err)
	}
	if len(stored) != 2 {
		t.Fatalf("stored = %d, want 2", len(stored))
	}

	wantBodies := map[string][]byte{"a.pdf": pdf, "b.txt": text}
	for _, got := range stored {
		want, ok := wantBodies[got.Name]
		if !ok {
			t.Fatalf("stored unexpected file %q", got.Name)
		}
		if got.Size != int64(len(want)) {
			t.Errorf("%s size = %d, want %d", got.Name, got.Size, len(want))
		}
		sum := sha256.Sum256(want)
		if got.SHA256 != hex.EncodeToString(sum[:]) {
			t.Errorf("%s sha256 = %q, want the plaintext digest", got.Name, got.SHA256)
		}
		if body := readStored(ctx, t, store, got.ObjectKey); !bytes.Equal(body, want) {
			t.Errorf("%s stored content is not byte-equal to the input", got.Name)
		}
	}
}

// TestInputExpiredLinkFailsClearly pins the user-visible refusal: a real
// expired SeaweedFS presign is a KindRefused error naming the file only.
func TestInputExpiredLinkFailsClearly(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)
	cfg := s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}
	endpoint, err := url.Parse(sw.S3URL)
	if err != nil {
		t.Fatalf("parse SeaweedFS URL: %v", err)
	}
	uploadInput(t, cfg, "inputs/t1/${filename}", "a.pdf", []byte("expired input"))

	link, err := s3post.PresignGet(cfg, "inputs/t1/a.pdf", time.Minute, time.Now().Add(-10*time.Minute))
	if err != nil {
		t.Fatalf("PresignGet: %v", err)
	}

	ctx, store := testWorkspace(t)
	f := inputfetch.New(inputfetch.Config{
		AllowedHosts: []string{endpoint.Hostname()},
		AllowPrivate: true,
		Timeout:      30 * time.Second,
	})
	_, err = f.Fetch(ctx, store, testTenant, testThread, testPrefix,
		[]inputfetch.File{{Name: "a.pdf", URL: link}})
	typed := wantKind(t, err, inputfetch.KindRefused)
	const want = `input "a.pdf": the link was refused or has expired`
	if typed.Error() != want {
		t.Fatalf("error = %q, want %q", typed, want)
	}
}

// uploadInput posts one object through a signed upload policy, the same path
// the dev issuer uses. It is how the test gets an object the presigned GET can
// then read with no credential header.
func uploadInput(t *testing.T, cfg s3post.Config, keyTemplate, name string, body []byte) {
	t.Helper()
	policy, err := s3post.Sign(cfg, keyTemplate, 10<<20, time.Minute, time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}

	var buf bytes.Buffer
	w := multipart.NewWriter(&buf)
	for field, value := range policy.Fields {
		if err := w.WriteField(field, value); err != nil {
			t.Fatalf("write field %q: %v", field, err)
		}
	}
	part, err := w.CreateFormFile("file", name)
	if err != nil {
		t.Fatalf("create form file: %v", err)
	}
	if _, err := part.Write(body); err != nil {
		t.Fatalf("write body: %v", err)
	}
	if err := w.Close(); err != nil {
		t.Fatalf("close multipart: %v", err)
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, policy.URL, &buf)
	if err != nil {
		t.Fatalf("build upload: %v", err)
	}
	req.Header.Set("Content-Type", w.FormDataContentType())
	client := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err := client.Do(req)
	if err != nil {
		t.Fatalf("upload: %v", err)
	}
	defer func() { _ = res.Body.Close() }()
	resp, _ := io.ReadAll(io.LimitReader(res.Body, 4<<10))
	if res.StatusCode < 200 || res.StatusCode > 299 {
		t.Fatalf("upload %q status = %d: %s", name, res.StatusCode, resp)
	}
}
