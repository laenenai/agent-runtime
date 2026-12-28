package delivery_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/vhost"
)

type bodyWriteSignalWriter struct {
	http.ResponseWriter
	entered chan struct{}
	once    sync.Once
}

func (w *bodyWriteSignalWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }

func (w *bodyWriteSignalWriter) Write(data []byte) (int, error) {
	w.once.Do(func() { w.entered <- struct{}{} })
	return w.ResponseWriter.Write(data)
}

func largeTestBundle(t *testing.T) []byte {
	t.Helper()
	manifest, err := os.ReadFile(filepath.Join(bundleFixturesDir, "01-minimal", "SKILL.md"))
	if err != nil {
		t.Fatal(err)
	}
	padding := make([]byte, 16*1024*1024)
	if _, err := rand.Read(padding); err != nil {
		t.Fatalf("generate incompressible test padding: %v", err)
	}
	var output bytes.Buffer
	compressed := gzip.NewWriter(&output)
	archive := tar.NewWriter(compressed)
	writeEntry := func(name string, typeflag byte, data []byte) {
		t.Helper()
		header := &tar.Header{Name: name, Typeflag: typeflag, Mode: 0o644, Size: int64(len(data))}
		if typeflag == tar.TypeDir {
			header.Mode = 0o755
			header.Size = 0
		}
		if err := archive.WriteHeader(header); err != nil {
			t.Fatalf("write large bundle header: %v", err)
		}
		if len(data) != 0 {
			if _, err := archive.Write(data); err != nil {
				t.Fatalf("write large bundle entry: %v", err)
			}
		}
	}
	writeEntry("./", tar.TypeDir, nil)
	writeEntry("./SKILL.md", tar.TypeReg, manifest)
	writeEntry("./assets/", tar.TypeDir, nil)
	writeEntry("./assets/padding.bin", tar.TypeReg, padding)
	if err := archive.Close(); err != nil {
		t.Fatal(err)
	}
	if err := compressed.Close(); err != nil {
		t.Fatal(err)
	}
	data := output.Bytes()
	if len(data) < 16*1024*1024 || len(data) > blob.MaxBundleBytes {
		t.Fatalf("large valid bundle size = %d; want between 16 MiB and MaxBundleBytes", len(data))
	}
	return data
}

func newDeadlineTestHandler(t *testing.T, registry *memstore.Store, objects blob.Store) (http.Handler, *apphosttest.Runtime, config.App) {
	t.Helper()
	runtime := apphosttest.NewRuntime(t, "agent-runtime:write-deadline")
	app := bundleTestApp(t, "appa", testIssuer, "appa-skills", runtime)
	limiter := ratelimit.New(ratelimit.Defaults, time.Now)
	service := delivery.NewService(delivery.Deps{
		Store: registry, Limiter: limiter, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now,
	})
	delivery.SetBundleWriteTimeoutForTest(service, 200*time.Millisecond)
	var handler http.Handler
	_, err := vhost.NewRouter([]config.App{app}, vhost.Deps{
		Store: registry, Blobs: objects, Limiter: limiter, Now: time.Now, JWKSClient: runtime.HTTPClient(),
	}, service.RPCHandler, func(host *vhost.Host) http.Handler {
		handler = service.BundleHandler(host, objects, 1)
		return handler
	})
	if err != nil || handler == nil {
		t.Fatalf("build deadline test handler: %v", err)
	}
	return handler, runtime, app
}

func TestBundleSlowReaderReleasesSlotAtDeadline(t *testing.T) {
	registry := memstore.New()
	objects := memblob.New()
	handler, runtime, app := newDeadlineTestHandler(t, registry, objects)
	data := largeTestBundle(t)
	fixture := &bundleEnvironment{store: registry, blobs: objects}
	version := fixture.addVersion(t, testIssuer, testTenant, "org/slow-reader", domain.VersionApproved, data)
	path := bundlePath(version.Name, version.Hash)
	token := runtime.Mint(t, app, string(ratelimit.ScopeFetch), nil)
	firstWrite := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		handler.ServeHTTP(&bodyWriteSignalWriter{ResponseWriter: w, entered: firstWrite}, request)
	}))
	var slowConnection net.Conn
	t.Cleanup(func() {
		if slowConnection != nil {
			_ = slowConnection.Close()
		}
		server.CloseClientConnections()
		server.Close()
	})

	dialCtx, cancelDial := context.WithTimeout(context.Background(), time.Second)
	defer cancelDial()
	slowConnection, err := (&net.Dialer{}).DialContext(dialCtx, "tcp", server.Listener.Addr().String())
	if err != nil {
		t.Fatalf("connect slow reader: %v", err)
	}
	if tcp, ok := slowConnection.(*net.TCPConn); ok {
		if err := tcp.SetReadBuffer(1024); err != nil {
			t.Fatalf("shrink slow reader receive buffer: %v", err)
		}
	}
	request, err := http.NewRequestWithContext(context.Background(), http.MethodGet, server.URL+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	if err := request.Write(slowConnection); err != nil {
		t.Fatalf("write slow-reader request: %v", err)
	}
	waitForSignal(t, firstWrite, "the real listener's first body write")

	type clientResult struct {
		status int
		body   []byte
		err    error
	}
	result := make(chan clientResult, 1)
	secondCtx, stopSecond := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopSecond()
	go func() {
		request, err := http.NewRequestWithContext(secondCtx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			result <- clientResult{err: err}
			return
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := server.Client().Do(request)
		if err != nil {
			result <- clientResult{err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil {
			err = readErr
		} else if closeErr != nil {
			err = closeErr
		}
		result <- clientResult{status: response.StatusCode, body: body, err: err}
	}()
	select {
	case second := <-result:
		if second.err != nil || second.status != http.StatusOK || !bytes.Equal(second.body, data) {
			t.Fatalf("second response = status %d, body matches = %v, err = %v; want 200 and verified bytes", second.status, bytes.Equal(second.body, data), second.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second client was not served after the slow reader's write deadline")
	}

	audits, err := registry.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 3 {
		t.Fatalf("delivery audits = %+v, %v; want slow-reader ok and write_failed followed by second ok", audits, err)
	}
	for index, wantOutcome := range []string{"ok", "write_failed", "ok"} {
		audit := audits[index]
		if audit.Outcome != wantOutcome {
			t.Errorf("audit[%d].Outcome = %q; want %q", index, audit.Outcome, wantOutcome)
		}
		if audit.Tenant != "" || audit.Deployment != "" || audit.Sub != "" || audit.Thread != "" ||
			audit.MJTI != "" || audit.JTI != "" || audit.Scope != "" || audit.SkillName != "" || audit.SkillHash != "" {
			t.Errorf("audit[%d] contains a claim, name or hash: %+v", index, audit)
		}
	}
}

type failNextAuditStore struct {
	store.Store
	mu       sync.Mutex
	failNext bool
}

func (s *failNextAuditStore) AppendDeliveryAudit(ctx context.Context, entry store.DeliveryAudit) error {
	s.mu.Lock()
	fail := s.failNext
	s.failNext = false
	s.mu.Unlock()
	if fail {
		return errors.New("test audit failure")
	}
	return s.Store.AppendDeliveryAudit(ctx, entry)
}

func TestBundleAuditFailureFailsClosed(t *testing.T) {
	registry := &failNextAuditStore{Store: memstore.New(), failNext: true}
	environment := newBundleEnvironment(t, bundleOptions{store: registry, maxConcurrent: 1})
	data := contractBundle(t, "01-minimal")
	version := environment.addVersion(t, testIssuer, testTenant, "org/audit-failure", domain.VersionApproved, data)
	token := environment.token(t, "appa", nil)
	path := bundlePath(version.Name, version.Hash)

	failed := environment.request(context.Background(), http.MethodGet, "appa", path, token)
	// The answer is the uniform JSON error every other failure uses, and
	// not one byte of the bundle.
	requireBundleError(t, failed, http.StatusInternalServerError, "internal")
	if failed.Header().Get("Content-Type") == "application/gzip" || bytes.Contains(failed.Body.Bytes(), data) {
		t.Fatalf("audit failure response leaked the bundle: Content-Type %q", failed.Header().Get("Content-Type"))
	}

	served := environment.request(context.Background(), http.MethodGet, "appa", path, token)
	requireBundleOK(t, served)
	if !bytes.Equal(served.Body.Bytes(), data) {
		t.Fatal("request after audit failure did not serve the verified bundle")
	}
	audits, err := registry.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 1 || audits[0].Outcome != "ok" {
		t.Fatalf("delivery audits = %+v, %v; want only the later request's ok row", audits, err)
	}
}
