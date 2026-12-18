package outputgrant_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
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
	"time"

	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/s3post"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestExportUploadsWithGrant proves the runtime's half of the contract against
// real storage: the object exists under the resolved key and its bytes and
// reported sha256 are the export's.
func TestExportUploadsWithGrant(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)
	policy, err := s3post.Sign(s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}, "dev/thread1/run1/${filename}", 1<<20, time.Minute, time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	g := outputgrant.Grant{
		URL:      policy.URL,
		Fields:   policy.Fields,
		MaxBytes: 1 << 20,
		Expires:  policy.Expires,
	}
	up := outputgrant.NewUploader(outputgrant.Config{
		// This test owns the plaintext path; encryption has its own case.
		RequireEncryption: false,
		AllowedHosts:      []string{hostOnly(t, policy.URL)},
		AllowPrivate:      true,
	})

	body := []byte("name,value\nalpha,1\n")
	artifact, err := up.Upload(context.Background(), "tenant1", g, "report.csv", bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if artifact.Key != "dev/thread1/run1/report.csv" {
		t.Errorf("key = %q, want the expanded template", artifact.Key)
	}
	if artifact.Size != int64(len(body)) {
		t.Errorf("size = %d, want %d", artifact.Size, len(body))
	}
	wantSum := sha256.Sum256(body)
	if artifact.Sha256 != hex.EncodeToString(wantSum[:]) {
		t.Errorf("sha256 = %q, want the plaintext's", artifact.Sha256)
	}
	stored := sw.Object(t, artifact.Key)
	if !bytes.Equal(stored, body) {
		t.Errorf("stored object = %q, want %q", stored, body)
	}
}

// TestExportEncryptedToRecipient proves the object in the app's bucket is age
// ciphertext and that decrypting it with the app's identity gives the export.
// The reported sha256 is of the plaintext, so the app can verify after opening
// it.
func TestExportEncryptedToRecipient(t *testing.T) {
	sw := testenv.StartSeaweedFS(t)
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("Generate: %v", err)
	}
	policy, err := s3post.Sign(s3post.Config{
		Endpoint:  sw.S3URL,
		Bucket:    sw.Bucket,
		AccessKey: sw.AccessKey,
		SecretKey: sw.SecretKey,
	}, "dev/thread1/run2/${filename}", 1<<20, time.Minute, time.Now())
	if err != nil {
		t.Fatalf("Sign: %v", err)
	}
	g := outputgrant.Grant{
		URL:       policy.URL,
		Fields:    policy.Fields,
		MaxBytes:  1 << 20,
		Expires:   policy.Expires,
		Recipient: agex.Recipient(identity),
	}
	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{hostOnly(t, policy.URL)},
		AllowPrivate:      true,
	})

	body := bytes.Repeat([]byte("secret report line\n"), 100)
	artifact, err := up.Upload(context.Background(), "tenant1", g, "report.txt", bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}

	stored := sw.Object(t, artifact.Key)
	if !agex.IsEncrypted(stored) {
		t.Fatalf("stored object is not age ciphertext: %q", stored[:min(len(stored), 40)])
	}
	if bytes.Contains(stored, body) {
		t.Fatal("the plaintext is present in the stored object")
	}
	plaintext, err := agex.DecryptIfEncrypted(stored, identity)
	if err != nil {
		t.Fatalf("decrypt stored object: %v", err)
	}
	if !bytes.Equal(plaintext, body) {
		t.Fatalf("decrypted object differs from the export")
	}
	wantSum := sha256.Sum256(body)
	if artifact.Sha256 != hex.EncodeToString(wantSum[:]) {
		t.Errorf("sha256 = %q, want the plaintext's", artifact.Sha256)
	}
	if artifact.Size != int64(len(body)) {
		t.Errorf("size = %d, want the plaintext size %d", artifact.Size, len(body))
	}
}

// TestGrantWithoutRecipientRefused is the fail-closed default: with encryption
// required and the tenant not opted out, a grant with no recipient is refused
// before any network request. The message is the one the API returns.
func TestGrantWithoutRecipientRefused(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{hostOnly(t, srv.URL)},
		AllowPrivate:      true,
	})
	g := grantFor(srv.URL, time.Now().Add(time.Minute), "")
	_, err := up.Upload(context.Background(), "tenant1", g, "report.txt", strings.NewReader("x"), 1)
	if !errors.Is(err, outputgrant.ErrRecipientRequired) {
		t.Fatalf("err = %v, want ErrRecipientRequired", err)
	}
	if err.Error() != "output grant needs a recipient key" {
		t.Errorf("error = %q, want the design's phrase", err)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("upload made %d requests, want 0", got)
	}
}

// TestPlaintextTenantOptOut proves a tenant in OUTPUT_PLAINTEXT_TENANTS may
// upload without a recipient, and that the uploader reports it as unencrypted
// so the audit record can say so.
func TestPlaintextTenantOptOut(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.Add(1)
		if err := r.ParseMultipartForm(1 << 20); err != nil { // #nosec G120 -- the request body is the test's own bounded input.
			t.Errorf("parse form: %v", err)
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		PlaintextTenants:  []string{"plain-tenant"},
		AllowedHosts:      []string{hostOnly(t, srv.URL)},
		AllowPrivate:      true,
	})
	g := grantFor(srv.URL, time.Now().Add(time.Minute), "")
	artifact, err := up.Upload(context.Background(), "plain-tenant", g, "report.txt", strings.NewReader("hello"), 5)
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if artifact.Size != 5 {
		t.Errorf("size = %d, want 5", artifact.Size)
	}
	if got := requests.Load(); got != 1 {
		t.Errorf("upload made %d requests, want 1", got)
	}
	if up.Encrypts(g, "plain-tenant") {
		t.Error("Encrypts = true for an opted-out tenant without a recipient")
	}
}

// TestGrantExpiredFailsClearly proves expiry is checked before work and that
// the failure is a clear grant error, not a storage status after the run.
func TestGrantExpiredFailsClearly(t *testing.T) {
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		requests.Add(1)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: false,
		AllowedHosts:      []string{hostOnly(t, srv.URL)},
		AllowPrivate:      true,
	})
	g := grantFor(srv.URL, time.Now().Add(-time.Second), "")
	_, err := up.Upload(context.Background(), "tenant1", g, "report.txt", strings.NewReader("x"), 1)
	if !errors.Is(err, outputgrant.ErrExpired) {
		t.Fatalf("err = %v, want ErrExpired", err)
	}
	if !strings.Contains(err.Error(), "expired") {
		t.Errorf("error = %q, want it to say the grant expired", err)
	}
	if got := requests.Load(); got != 0 {
		t.Errorf("upload made %d requests, want 0", got)
	}
}

// TestGrantNeverInEventsOrLogs proves the grant is not a bearer secret that
// leaks through the obvious channels: the uploader logs nothing even when the
// storage refuses, its error carries neither the URL nor a signed field, and
// the artifact shape that events and audit records carry has no grant fields.
func TestGrantNeverInEventsOrLogs(t *testing.T) {
	const (
		urlMarker   = "URL-SECRET-7f3a"
		fieldMarker = "FIELD-SECRET-91bc"
		signature   = "SIGNATURE-SECRET-5e2d"
	)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, "refused "+signature, http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)

	var logs bytes.Buffer
	previous := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(previous) })

	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: false,
		AllowedHosts:      []string{hostOnly(t, srv.URL)},
		AllowPrivate:      true,
	})
	g := grantFor(srv.URL+"?marker="+urlMarker, time.Now().Add(time.Minute), "")
	g.Fields["policy"] = fieldMarker
	g.Fields["x-amz-signature"] = signature
	_, err := up.Upload(context.Background(), "tenant1", g, "report.txt", strings.NewReader("hello"), 5)
	if err == nil {
		t.Fatal("upload succeeded against a refusing storage")
	}
	message := err.Error()
	for _, marker := range []string{urlMarker, fieldMarker, signature, srv.URL} {
		if strings.Contains(message, marker) {
			t.Errorf("error contains %q: %s", marker, message)
		}
		if strings.Contains(logs.String(), marker) {
			t.Errorf("log contains %q: %s", marker, logs.String())
		}
	}

	artifact := outputgrant.Artifact{
		Name:   "report.txt",
		Key:    "dev/t/r/report.txt",
		Size:   5,
		Sha256: "abc",
	}
	encoded, err := json.Marshal(artifact)
	if err != nil {
		t.Fatalf("marshal artifact: %v", err)
	}
	if strings.Contains(string(encoded), urlMarker) || strings.Contains(string(encoded), fieldMarker) {
		t.Errorf("artifact payload carries the grant: %s", encoded)
	}
	var fields map[string]any
	if err := json.Unmarshal(encoded, &fields); err != nil {
		t.Fatalf("unmarshal artifact: %v", err)
	}
	for _, key := range []string{"url", "fields", "policy", "recipient"} {
		if _, ok := fields[key]; ok {
			t.Errorf("artifact payload has grant field %q", key)
		}
	}
}

// TestNoPlaintextOnDiskWhenEncrypting proves the encrypted path never writes
// the export's plaintext to disk. The test points TMPDIR at a private
// directory, uploads a payload with a unique marker, and scans that directory
// while the storage server is receiving the body and again after the upload.
// A plaintext spool — even one removed by a defer — is found during the
// request and fails the test.
func TestNoPlaintextOnDiskWhenEncrypting(t *testing.T) {
	root := t.TempDir()
	tmp := filepath.Join(root, "tmp")
	if err := os.Mkdir(tmp, 0o700); err != nil {
		t.Fatalf("mkdir TMPDIR: %v", err)
	}
	t.Setenv("TMPDIR", tmp)

	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	marker := []byte("PLAINTEXT-MARKER-6f1c0a9e")
	var foundDuring []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Read the whole body, as S3 would before answering, then look at the
		// runtime's temporary directory while the upload is still in flight.
		_, _ = io.Copy(io.Discard, r.Body)
		foundDuring = filesContaining(t, tmp, marker)
		w.WriteHeader(http.StatusNoContent)
	}))
	t.Cleanup(srv.Close)

	up := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{hostOnly(t, srv.URL)},
		AllowPrivate:      true,
	})
	g := grantFor(srv.URL, time.Now().Add(time.Minute), agex.Recipient(identity))
	body := append(bytes.Repeat([]byte("ciphertext-only "), 64), marker...)
	artifact, err := up.Upload(context.Background(), "tenant1", g, "report.txt", bytes.NewReader(body), int64(len(body)))
	if err != nil {
		t.Fatalf("Upload: %v", err)
	}
	if artifact.Size != int64(len(body)) {
		t.Errorf("size = %d, want %d", artifact.Size, len(body))
	}
	if len(foundDuring) != 0 {
		t.Fatalf("plaintext is on disk during the upload: %v", foundDuring)
	}
	if found := filesContaining(t, tmp, marker); len(found) != 0 {
		t.Fatalf("plaintext is on disk after the upload: %v", found)
	}
}

// filesContaining returns the files under root whose contents contain marker.
// It is deliberately a byte scan: any file that holds the export, whatever its
// name, is a leak.
func filesContaining(t *testing.T, root string, marker []byte) []string {
	t.Helper()
	var found []string
	err := filepath.WalkDir(root, func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			return nil
		}
		data, err := os.ReadFile(path) // #nosec G122/G304 -- a test-owned temporary tree, not an attacker-controlled path.
		if err != nil {
			return err
		}
		if bytes.Contains(data, marker) {
			found = append(found, path)
		}
		return nil
	})
	if err != nil {
		t.Fatalf("scan %s: %v", root, err)
	}
	return found
}

// grantFor builds a valid grant for an httptest endpoint. maxBytes is a
// mebibyte, which is larger than every test body.
func grantFor(endpoint string, expires time.Time, recipient string) outputgrant.Grant {
	return outputgrant.Grant{
		URL: endpoint,
		Fields: map[string]string{
			"key": "dev/thread1/run1/${filename}",
		},
		MaxBytes:  1 << 20,
		Expires:   expires,
		Recipient: recipient,
	}
}

// hostOnly returns the host (with port) of a URL, which is the form the
// uploader's allowlist compares.
func hostOnly(t *testing.T, raw string) string {
	t.Helper()
	parsed, err := url.Parse(raw)
	if err != nil || parsed.Host == "" {
		t.Fatalf("unexpected test URL %q", raw)
	}
	return parsed.Host
}
