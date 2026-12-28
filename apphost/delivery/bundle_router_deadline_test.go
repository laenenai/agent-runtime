package delivery_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/vhost"
)

func newDeadlineTestRouter(t *testing.T, registry *memstore.Store, objects blob.Store) (http.Handler, *apphosttest.Runtime, config.App) {
	t.Helper()
	runtime := apphosttest.NewRuntime(t, "agent-runtime:router-deadline")
	app := bundleTestApp(t, "appa", testIssuer, "appa-skills", runtime)
	limiter := ratelimit.New(ratelimit.Defaults, time.Now)
	service := delivery.NewService(delivery.Deps{
		Store: registry, Limiter: limiter, Logger: slog.New(slog.NewTextHandler(io.Discard, nil)), Now: time.Now,
	})
	delivery.SetBundleWriteTimeoutForTest(service, 200*time.Millisecond)
	router, err := vhost.NewRouter([]config.App{app}, vhost.Deps{
		Store: registry, Blobs: objects, Limiter: limiter, Now: time.Now, JWKSClient: runtime.HTTPClient(),
	}, service.RPCHandler, func(host *vhost.Host) http.Handler {
		return service.BundleHandler(host, objects, 1)
	})
	if err != nil {
		t.Fatalf("build deadline test router: %v", err)
	}
	return router, runtime, app
}

func TestBundleDeadlineThroughVhostRouter(t *testing.T) {
	registry := memstore.New()
	objects := memblob.New()
	router, runtime, app := newDeadlineTestRouter(t, registry, objects)
	data := largeTestBundle(t)
	fixture := &bundleEnvironment{store: registry, blobs: objects}
	version := fixture.addVersion(t, testIssuer, testTenant, "org/router-slow-reader", domain.VersionApproved, data)
	path := bundlePath(version.Name, version.Hash)
	token := runtime.Mint(t, app, string(ratelimit.ScopeFetch), nil)
	firstWrite := make(chan struct{}, 2)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, request *http.Request) {
		clone := request.Clone(request.Context())
		clone.TLS = &tls.ConnectionState{ServerName: app.Host}
		router.ServeHTTP(&bodyWriteSignalWriter{ResponseWriter: w, entered: firstWrite}, clone)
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
	request.Host = app.Host
	request.Header.Set("Authorization", "Bearer "+token)
	if err := request.Write(slowConnection); err != nil {
		t.Fatalf("write slow-reader request: %v", err)
	}
	waitForSignal(t, firstWrite, "the real router's first body write")

	type routerClientResult struct {
		status int
		body   []byte
		err    error
	}
	result := make(chan routerClientResult, 1)
	secondCtx, stopSecond := context.WithTimeout(context.Background(), 5*time.Second)
	defer stopSecond()
	go func() {
		request, err := http.NewRequestWithContext(secondCtx, http.MethodGet, server.URL+path, nil)
		if err != nil {
			result <- routerClientResult{err: err}
			return
		}
		request.Host = app.Host
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := server.Client().Do(request)
		if err != nil {
			result <- routerClientResult{err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		closeErr := response.Body.Close()
		if readErr != nil {
			err = readErr
		} else if closeErr != nil {
			err = closeErr
		}
		result <- routerClientResult{status: response.StatusCode, body: body, err: err}
	}()
	select {
	case second := <-result:
		if second.err != nil || second.status != http.StatusOK || !bytes.Equal(second.body, data) {
			t.Fatalf("second router response = status %d, body matches = %v, err = %v; want 200 and verified bytes", second.status, bytes.Equal(second.body, data), second.err)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("second router client was not served after the slow reader's deadline")
	}

	audits, err := registry.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 3 {
		t.Fatalf("router delivery audits = %+v, %v; want ok, write_failed, ok", audits, err)
	}
	for index, wantOutcome := range []string{"ok", "write_failed", "ok"} {
		if audits[index].Outcome != wantOutcome {
			t.Errorf("audit[%d].Outcome = %q; want %q", index, audits[index].Outcome, wantOutcome)
		}
	}
}

func TestBundleUnsupportedWriteDeadlineFailsClosed(t *testing.T) {
	registry := memstore.New()
	objects := memblob.New()
	handler, runtime, app := newDeadlineTestHandler(t, registry, objects)
	data := contractBundle(t, "01-minimal")
	fixture := &bundleEnvironment{store: registry, blobs: objects}
	version := fixture.addVersion(t, testIssuer, testTenant, "org/no-deadline-support", domain.VersionApproved, data)
	token := runtime.Mint(t, app, string(ratelimit.ScopeFetch), nil)
	request := httptest.NewRequestWithContext(context.Background(), http.MethodGet, "https://"+app.Host+bundlePath(version.Name, version.Hash), nil)
	request.Header.Set("Authorization", "Bearer "+token)
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	requireBundleError(t, response, http.StatusInternalServerError, "internal")
	if bytes.Contains(response.Body.Bytes(), data) {
		t.Fatal("unsupported write deadline leaked bundle bytes")
	}
	// Nothing was delivered, so the audit must not claim a delivery.
	audits, err := registry.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 1 || audits[0].Outcome != "internal" {
		t.Fatalf("delivery audits = %+v, %v; want one internal row and no ok row", audits, err)
	}
}
