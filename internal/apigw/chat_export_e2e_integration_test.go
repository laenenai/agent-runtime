package apigw_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"filippo.io/age"

	"github.com/laenenai/agent-runtime/internal/outputgrant"
)

// exportStorage is the dev app's bucket for the chat export test: the
// runtime's uploader POSTs each export into fakeOutputStorage, and a GET of
// /obj/<key> serves what was stored, the way a presigned link would.
type exportStorage struct{ *fakeOutputStorage }

func (s exportStorage) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, "/obj/") {
		key, err := url.PathUnescape(strings.TrimPrefix(r.URL.Path, "/obj/"))
		if err != nil {
			http.NotFound(w, r)
			return
		}
		objects, _, _ := s.snapshot()
		body, ok := objects[key]
		if !ok {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(body)
		return
	}
	s.fakeOutputStorage.ServeHTTP(w, r)
}

// exportIssuer is chatE2EIssuer plus the dev issuer's grant and export
// endpoints: POST /grant mints a fresh age identity and a POST grant into
// storage, and POST /export answers with a link to one stored export.
type exportIssuer struct {
	*chatE2EIssuer
	storage string
}

func (i *exportIssuer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.URL.Path {
	case "/grant":
		i.count(r.URL.Path)
		var req struct {
			Thread string `json:"thread"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		identity, err := age.GenerateX25519Identity() //nolint:staticcheck // X25519 is the grant recipient format the dev issuer mints (§13a).
		if err != nil {
			http.Error(w, "no key", http.StatusInternalServerError)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"url":       i.storage + "/app-artifacts",
			"fields":    map[string]string{"key": "dev/" + req.Thread + "/0123456789abcdef/${filename}", "policy": "dev-policy"},
			"max_bytes": 1 << 20,
			"expires":   time.Now().Add(time.Hour).UTC().Truncate(time.Second),
			"recipient": identity.Recipient().String(),
			"identity":  identity.String(),
		})
	case "/export":
		i.count(r.URL.Path)
		var req struct {
			Thread string `json:"thread"`
			Key    string `json:"key"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil || !strings.HasPrefix(req.Key, "dev/"+req.Thread+"/") {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"url": i.storage + "/obj/" + url.PathEscape(req.Key)})
	default:
		i.chatE2EIssuer.ServeHTTP(w, r)
	}
}

// count records one request the way chatE2EIssuer does for its endpoints.
func (i *chatE2EIssuer) count(path string) {
	i.mu.Lock()
	defer i.mu.Unlock()
	i.hits[path]++
}

// TestChatGetsExportFromAppStorage drives `artctl chat` (the binary) on an app
// thread whose message carries the dev issuer's output grant: the run writes a
// file in the sandbox and exports it, the runtime age-encrypts it into the
// app's storage, and the chat's /get fetches it from there, decrypts it with
// the grant's identity and saves it byte-identical to what the run wrote. No
// legacy run token and no GetArtifact are involved.
func TestChatGetsExportFromAppStorage(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate and a local sandbox")
	}
	const content = "quarterly report\nrow,1\nrow,2\n"
	storage := exportStorage{&fakeOutputStorage{objects: map[string][]byte{}, fields: map[string]string{}}}
	s3 := httptest.NewServer(storage)
	t.Cleanup(s3.Close)
	grants := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{strings.TrimPrefix(s3.URL, "http://")},
		AllowPrivate:      true,
	})
	world := startOutputWorld(t, grants)
	world.model.script(func(call int) []string {
		switch call {
		case 1:
			return outputToolCall("bash", map[string]string{"code": fmt.Sprintf("printf %q > out.txt", content)})
		case 2:
			return outputToolCall("export_artifact", map[string]string{"path": "out.txt"})
		default:
			return e2eText("exported")
		}
	})
	issuer := &exportIssuer{chatE2EIssuer: &chatE2EIssuer{app: world.app, hits: map[string]int{}}, storage: s3.URL}
	issuerSrv := httptest.NewServer(issuer)
	t.Cleanup(issuerSrv.Close)

	t.Setenv("XDG_STATE_HOME", t.TempDir())
	t.Setenv("NO_COLOR", "1")
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	bin := buildArtctl(ctx, t)
	dir := t.TempDir()
	text, err := runChatIn(ctx, dir, bin, "please export the report\n/get\n/get out.txt\n/quit\n",
		"--api", world.gw.url,
		"--issuer", issuerSrv.URL,
		"--tenant", "chattenant",
		"--user", "chatuser",
		"--space", "chatspace",
	)
	if err != nil {
		t.Fatalf("artctl chat: %v\n%s", err, text)
	}
	t.Logf("chat transcript:\n%s", text)
	if strings.Contains(text, "✗") {
		t.Errorf("the chat reported a failure:\n%s", text)
	}
	listed, saved := strings.Index(text, "out.txt"), strings.Index(text, "saved ./out.txt")
	if listed < 0 || saved < 0 || listed >= saved {
		t.Errorf("bare /get did not list the export before it was downloaded:\n%s", text)
	}

	got, err := os.ReadFile(filepath.Join(dir, "out.txt")) // #nosec G304 -- the test's own temp dir.
	if err != nil {
		t.Fatalf("read the file /get saved: %v", err)
	}
	if !bytes.Equal(got, []byte(content)) {
		t.Fatalf("/get saved %q, want the run's file byte-identical: %q", got, content)
	}
	if !strings.Contains(text, fmt.Sprintf("saved ./out.txt (%d B)", len(content))) {
		t.Errorf("the transcript does not report the saved file:\n%s", text)
	}

	objects, _, requests := storage.snapshot()
	if requests != 1 || len(objects) != 1 {
		t.Fatalf("storage holds %d objects from %d uploads, want one export", len(objects), requests)
	}
	for key, stored := range objects {
		if !strings.HasPrefix(key, "dev/") || !strings.HasSuffix(key, "/0123456789abcdef/out.txt") {
			t.Errorf("export key = %q, want the grant's dev/<thread>/<run>/out.txt", key)
		}
		if !bytes.HasPrefix(stored, []byte("age-encryption.org/v1\n")) || bytes.Contains(stored, []byte("quarterly")) {
			t.Errorf("the app's storage holds plaintext, want age ciphertext to the grant's recipient")
		}
	}
	for path, want := range map[string]int{"/grant": 1, "/export": 1, "/token": 0} {
		if n := issuer.asked(path); n != want {
			t.Errorf("issuer %s asked %d times, want %d", path, n, want)
		}
	}
}
