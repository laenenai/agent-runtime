package delivery_test

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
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

const (
	bundleFixturesDir = "../../docs/contracts/app-runtime-v1/fixtures"
	bundlePrefix      = "/skills/v1/bundles/"
	otherIssuer       = domain.Issuer("https://b.apphost.example.eu")
	otherTenant       = domain.Tenant("org_01ARZ3NDEKTSV4RRFFQ69G5FAV")
)

var fixture01Digest = domain.SkillHash("sha256:76fa5a5aa2d747e6b47dab38c428eaabc9e4848b647d9e67930f02cb90c2b273")

type bundleOptions struct {
	store         store.Store
	blobs         blob.Store
	limits        map[ratelimit.Scope]ratelimit.Limits
	maxKeys       int
	logger        *slog.Logger
	maxConcurrent int
	secondApp     bool
}

type bundleEnvironment struct {
	runtime *apphosttest.Runtime
	rogue   *apphosttest.Runtime
	apps    []config.App
	store   store.Store
	blobs   blob.Store
	objects *memblob.Store
	limiter *ratelimit.Limiter
	router  *vhost.Router
	// handlers makes it possible to exercise a direct ResponseWriter without routing.
	handlers map[string]http.Handler
}

func newBundleEnvironment(t *testing.T, options bundleOptions) *bundleEnvironment {
	t.Helper()
	runtime := apphosttest.NewRuntime(t, "agent-runtime:test-eu-1")
	rogue := apphosttest.NewRuntime(t, "agent-runtime:rogue-eu-1")
	now := func() time.Time { return testNow }
	runtime.Now, rogue.Now = now, now
	apps := []config.App{bundleTestApp(t, "appa", testIssuer, "appa-skills", runtime)}
	if options.secondApp {
		apps = append(apps, bundleTestApp(t, "appb", otherIssuer, "appb-skills", runtime))
	}
	registryStore := options.store
	if registryStore == nil {
		registryStore = memstore.New()
	}
	objects := options.blobs
	var memoryObjects *memblob.Store
	if objects == nil {
		memoryObjects = memblob.New()
		objects = memoryObjects
	}
	limits := options.limits
	if limits == nil {
		limits = ratelimit.Defaults
	}
	maxKeys := options.maxKeys
	if maxKeys == 0 {
		maxKeys = 1024
	}
	limiter := ratelimit.NewBounded(limits, now, maxKeys)
	logger := options.logger
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	maxConcurrent := options.maxConcurrent
	if maxConcurrent == 0 {
		maxConcurrent = 4
	}
	service := delivery.NewService(delivery.Deps{Store: registryStore, Limiter: limiter, Logger: logger, Now: now})
	handlers := make(map[string]http.Handler, len(apps))
	router, err := vhost.NewRouter(apps, vhost.Deps{
		Store: registryStore, Blobs: objects, Limiter: limiter, Logger: logger, Now: now,
		JWKSClient: runtime.HTTPClient(),
	}, service.RPCHandler, func(host *vhost.Host) http.Handler {
		handler := service.BundleHandler(host, objects, maxConcurrent)
		handlers[host.App.Name] = handler
		return handler
	})
	if err != nil {
		t.Fatalf("NewRouter: %v", err)
	}
	return &bundleEnvironment{
		runtime: runtime, rogue: rogue, apps: apps, store: registryStore, blobs: objects,
		objects: memoryObjects, limiter: limiter, router: router, handlers: handlers,
	}
}

func bundleTestApp(t *testing.T, name string, issuer domain.Issuer, audience string, runtime *apphosttest.Runtime) config.App {
	t.Helper()
	host := strings.TrimPrefix(string(issuer), "https://")
	certPEM, keyPEM, _ := apphosttest.NewCert(t, host)
	dir := t.TempDir()
	certFile, keyFile := filepath.Join(dir, "tls.crt"), filepath.Join(dir, "tls.key")
	if err := os.WriteFile(certFile, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyFile, keyPEM, 0o600); err != nil {
		t.Fatal(err)
	}
	return config.App{
		Name: name, Issuer: string(issuer), Host: host, SkillsAudience: audience,
		TLSCertFile: certFile, TLSKeyFile: keyFile,
		Runtimes: []config.Runtime{{DeploymentID: runtime.DeploymentID, JWKSURL: runtime.JWKSURL()}},
	}
}

func (e *bundleEnvironment) app(t *testing.T, name string) config.App {
	t.Helper()
	for _, app := range e.apps {
		if app.Name == name {
			return app
		}
	}
	t.Fatalf("unknown test app %q", name)
	return config.App{}
}

func (e *bundleEnvironment) token(t *testing.T, appName string, mutate func(map[string]any)) string {
	t.Helper()
	return e.runtime.Mint(t, e.app(t, appName), string(ratelimit.ScopeFetch), mutate)
}

type deadlineResponseRecorder struct {
	*httptest.ResponseRecorder
}

func (r *deadlineResponseRecorder) SetWriteDeadline(time.Time) error { return nil }

func (e *bundleEnvironment) request(ctx context.Context, method, appName, path, token string) *httptest.ResponseRecorder {
	var app config.App
	for _, candidate := range e.apps {
		if candidate.Name == appName {
			app = candidate
			break
		}
	}
	request := httptest.NewRequestWithContext(ctx, method, "https://"+app.Host+path, nil)
	request.TLS = &tls.ConnectionState{ServerName: app.Host}
	if token != "" {
		request.Header.Set("Authorization", "Bearer "+token)
	}
	recorder := httptest.NewRecorder()
	e.router.ServeHTTP(&deadlineResponseRecorder{ResponseRecorder: recorder}, request)
	return recorder
}

func (e *bundleEnvironment) start(ctx context.Context, method, appName, path, token string) <-chan *httptest.ResponseRecorder {
	done := make(chan *httptest.ResponseRecorder, 1)
	go func() { done <- e.request(ctx, method, appName, path, token) }()
	return done
}

func awaitBundle(t *testing.T, done <-chan *httptest.ResponseRecorder) *httptest.ResponseRecorder {
	t.Helper()
	select {
	case response := <-done:
		return response
	case <-time.After(3 * time.Second):
		t.Fatal("bundle request did not return within three seconds")
		return nil
	}
}

func contractBundle(t *testing.T, fixture string) []byte {
	t.Helper()
	return apphosttest.Bundle(t, filepath.Join(bundleFixturesDir, fixture))
}

func bundlePath(name domain.QualifiedName, hash domain.SkillHash) string {
	return bundlePrefix + strings.ReplaceAll(string(name), "/", "%2F") + "/" + string(hash)
}

func (e *bundleEnvironment) addVersion(t *testing.T, issuer domain.Issuer, tenant domain.Tenant, name string, state domain.VersionState, data []byte) domain.Version {
	t.Helper()
	qualified, err := domain.ParseQualifiedName(name)
	if err != nil {
		t.Fatalf("ParseQualifiedName: %v", err)
	}
	result, key, err := blob.VerifiedPut(context.Background(), e.blobs, issuer, data)
	if err != nil {
		t.Fatalf("VerifiedPut: %v", err)
	}
	hash, err := domain.ParseSkillHash(result.Hash)
	if err != nil {
		t.Fatalf("ParseSkillHash: %v", err)
	}
	input := store.NewVersion{
		Issuer: issuer, Tenant: tenant, Name: qualified, Hash: hash,
		BlobKey: key.String(), SizeBytes: int64(len(data)), PublishedBy: "publisher", PublishedAt: testNow,
	}
	version, _, err := e.store.CreateVersion(context.Background(), input)
	if err != nil {
		t.Fatalf("CreateVersion: %v", err)
	}
	switch state {
	case domain.VersionPending:
	case domain.VersionRejected:
		version, err = e.store.Reject(context.Background(), issuer, tenant, qualified, hash, "reviewer", testNow)
	case domain.VersionApproved, domain.VersionRetired:
		version, err = e.store.Approve(context.Background(), issuer, tenant, qualified, hash, admittingPolicy(), "reviewer", testNow, false)
		if err == nil && state == domain.VersionRetired {
			version, err = e.store.Retire(context.Background(), issuer, tenant, qualified, hash, "reviewer", testNow)
		}
	default:
		t.Fatalf("unknown version state %q", state)
	}
	if err != nil {
		t.Fatalf("set version state %q: %v", state, err)
	}
	return version
}

func (e *bundleEnvironment) stop(t *testing.T, issuer domain.Issuer, tenant domain.Tenant, version domain.Version) {
	t.Helper()
	_, err := e.store.ApplyStop(context.Background(), issuer, tenant, store.StopRequest{
		Target: domain.StopTarget{Name: version.Name}, Action: domain.ActionStop,
		Reason: "test stop", By: "reviewer", Decided: testNow.Add(-time.Minute),
	})
	if err != nil {
		t.Fatalf("ApplyStop: %v", err)
	}
}

func requireBundleError(t *testing.T, response *httptest.ResponseRecorder, status int, code string) {
	t.Helper()
	if response.Code != status {
		t.Fatalf("status = %d; want %d; body = %q", response.Code, status, response.Body.String())
	}
	if got := response.Header().Get("Cache-Control"); got != "no-store" {
		t.Errorf("Cache-Control = %q; want no-store", got)
	}
	if got := response.Header().Get("Content-Type"); got != "application/json" {
		t.Errorf("Content-Type = %q; want application/json", got)
	}
	wantBody := `{"code":"` + code + `"}`
	if got := response.Body.String(); got != wantBody {
		t.Errorf("body = %q; want %q", got, wantBody)
	}
}

func requireBundleOK(t *testing.T, response *httptest.ResponseRecorder) {
	t.Helper()
	if response.Code != http.StatusOK {
		t.Fatalf("status = %d; want 200; body = %q", response.Code, response.Body.String())
	}
}

func TestParseBundlePath(t *testing.T) {
	const hex64 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	tests := []struct {
		name string
		path string
		ok   bool
		qn   domain.QualifiedName
		hash domain.SkillHash
	}{
		{name: "QN-1 escaped slash", path: bundlePrefix + "org%2Finvoice-reader/sha256:" + hex64, ok: true, qn: "org/invoice-reader", hash: "sha256:" + hex64},
		{name: "lowercase escape and escaped colon", path: bundlePrefix + "org%2finvoice-reader/sha256%3A" + hex64, ok: true, qn: "org/invoice-reader", hash: "sha256:" + hex64},
		{name: "QN-2 literal slash", path: bundlePrefix + "org/invoice-reader/sha256:" + hex64},
		{name: "QN-2 double encoded slash", path: bundlePrefix + "org%252Finvoice-reader/sha256:" + hex64},
		{name: "uppercase hex", path: bundlePrefix + "org%2Finvoice-reader/sha256:" + strings.ToUpper(hex64)},
		{name: "trailing slash", path: bundlePrefix + "org%2Finvoice-reader/sha256:" + hex64 + "/"},
		{name: "extra segment", path: bundlePrefix + "org%2Finvoice-reader/extra/sha256:" + hex64},
		{name: "empty name", path: bundlePrefix + "/sha256:" + hex64},
		{name: "short hash", path: bundlePrefix + "org%2Finvoice-reader/sha256:" + hex64[:63]},
		{name: "bad space id", path: bundlePrefix + "space%2Fspc_bad%2Fx/sha256:" + hex64},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			name, hash, ok := delivery.ParseBundlePath(test.path)
			if ok != test.ok || name != test.qn || hash != test.hash {
				t.Fatalf("ParseBundlePath() = %q, %q, %v; want %q, %q, %v", name, hash, ok, test.qn, test.hash, test.ok)
			}
		})
	}
}

func TestBundleGet200(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{})
	data := contractBundle(t, "01-minimal")
	version := environment.addVersion(t, testIssuer, testTenant, "org/invoice-reader", domain.VersionApproved, data)
	token := environment.token(t, "appa", nil)
	response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(version.Name, version.Hash), token)
	requireBundleOK(t, response)
	if !bytes.Equal(response.Body.Bytes(), data) {
		t.Fatal("response body differs from the stored bundle bytes")
	}
	if got := response.Header().Get("Content-Type"); got != "application/gzip" {
		t.Errorf("Content-Type = %q; want application/gzip", got)
	}
	if got, want := response.Header().Get("ETag"), `"`+string(fixture01Digest)+`"`; got != want {
		t.Errorf("ETag = %q; want %q", got, want)
	}
	if got := response.Header().Get("Cache-Control"); got != "private, immutable" {
		t.Errorf("Cache-Control = %q; want private, immutable", got)
	}
	if got := response.Header().Get("Content-Length"); got != strconv.Itoa(len(data)) {
		t.Errorf("Content-Length = %q; want %d", got, len(data))
	}
	if got := response.Header().Get("x-request-id"); len(got) != 32 {
		t.Errorf("x-request-id = %q; want 32 lowercase hex characters", got)
	}
	audits, err := environment.store.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 1 || audits[0].Outcome != "ok" {
		t.Fatalf("delivery audits = %+v, %v; want one ok row", audits, err)
	}
	audit := audits[0]
	if audit.Tenant != "" || audit.Deployment != "" || audit.Sub != "" || audit.Thread != "" ||
		audit.MJTI != "" || audit.JTI != "" || audit.Scope != "" || audit.SkillName != "" || audit.SkillHash != "" {
		t.Fatalf("bundle audit contains a claim, name or hash: %+v", audit)
	}
}

func TestBundleGetErrors(t *testing.T) {
	t.Run("400", func(t *testing.T) {
		environment := newBundleEnvironment(t, bundleOptions{})
		path := bundlePrefix + "org%252Finvoice-reader/" + string(fixture01Digest)
		response := environment.request(context.Background(), http.MethodGet, "appa", path, environment.token(t, "appa", nil))
		requireBundleError(t, response, http.StatusBadRequest, "invalid_argument")
	})
	t.Run("401 before path parsing", func(t *testing.T) {
		environment := newBundleEnvironment(t, bundleOptions{})
		path := bundlePrefix + "org%252Finvoice-reader/" + string(fixture01Digest)
		response := environment.request(context.Background(), http.MethodGet, "appa", path, "")
		requireBundleError(t, response, http.StatusUnauthorized, "unauthenticated")
	})
	t.Run("403", func(t *testing.T) {
		var logs bytes.Buffer
		logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
		environment := newBundleEnvironment(t, bundleOptions{logger: logger})
		version := environment.addVersion(t, testIssuer, testTenant, "org/stopped", domain.VersionApproved, contractBundle(t, "01-minimal"))
		environment.stop(t, testIssuer, testTenant, version)
		path := bundlePath(version.Name, version.Hash)
		response := environment.request(context.Background(), http.MethodGet, "appa", path, environment.token(t, "appa", nil))
		requireBundleError(t, response, http.StatusForbidden, "skill_stopped")
		for _, forbidden := range []string{string(version.Name), string(version.Hash), path} {
			if strings.Contains(logs.String(), forbidden) {
				t.Errorf("stopped refusal logs contain forbidden skill identity %q:\n%s", forbidden, logs.String())
			}
		}
	})
	t.Run("404", func(t *testing.T) {
		environment := newBundleEnvironment(t, bundleOptions{})
		response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath("org/absent", fixture01Digest), environment.token(t, "appa", nil))
		requireBundleError(t, response, http.StatusNotFound, "not_found")
	})
	t.Run("429", func(t *testing.T) {
		environment := newBundleEnvironment(t, bundleOptions{limits: map[ratelimit.Scope]ratelimit.Limits{
			ratelimit.ScopeFetch: {PerRun: 1, PerThread: 120, PerTenant: 1500, PerRuntime: 6000},
		}})
		version := environment.addVersion(t, testIssuer, testTenant, "org/limited", domain.VersionApproved, contractBundle(t, "01-minimal"))
		token := environment.token(t, "appa", nil)
		first := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(version.Name, version.Hash), token)
		requireBundleOK(t, first)
		response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(version.Name, version.Hash), token)
		requireBundleError(t, response, http.StatusTooManyRequests, "rate_limited")
		if got := response.Header().Get("Retry-After"); got != "60" {
			t.Errorf("Retry-After = %q; want 60", got)
		}
	})
}

func TestBundle404ByteIdentical(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{secondApp: true})
	data := contractBundle(t, "01-minimal")
	invisible := environment.addVersion(t, testIssuer, testTenant, "space/"+otherSpace+"/invisible", domain.VersionApproved, data)
	pending := environment.addVersion(t, testIssuer, testTenant, "org/pending", domain.VersionPending, data)
	rejected := environment.addVersion(t, testIssuer, testTenant, "org/rejected", domain.VersionRejected, data)
	retired := environment.addVersion(t, testIssuer, testTenant, "org/retired", domain.VersionRetired, data)
	otherApp := environment.addVersion(t, otherIssuer, testTenant, "org/other-app", domain.VersionApproved, data)
	stoppedPending := environment.addVersion(t, testIssuer, testTenant, "org/stopped-pending", domain.VersionPending, data)
	environment.stop(t, testIssuer, testTenant, stoppedPending)
	paths := map[string]string{
		"absent":          bundlePath("org/absent", fixture01Digest),
		"invisible":       bundlePath(invisible.Name, invisible.Hash),
		"pending":         bundlePath(pending.Name, pending.Hash),
		"rejected":        bundlePath(rejected.Name, rejected.Hash),
		"retired":         bundlePath(retired.Name, retired.Hash),
		"other app":       bundlePath(otherApp.Name, otherApp.Hash),
		"stopped pending": bundlePath(stoppedPending.Name, stoppedPending.Hash),
	}
	var wantStatus int
	var wantBody string
	var wantHeaders http.Header
	for _, name := range []string{"absent", "invisible", "pending", "rejected", "retired", "other app", "stopped pending"} {
		t.Run(name, func(t *testing.T) {
			response := environment.request(context.Background(), http.MethodGet, "appa", paths[name], environment.token(t, "appa", nil))
			requireBundleError(t, response, http.StatusNotFound, "not_found")
			headers := response.Header().Clone()
			headers.Del("x-request-id")
			headers.Del("Date")
			if wantBody == "" {
				wantStatus, wantBody, wantHeaders = response.Code, response.Body.String(), headers
				return
			}
			if response.Code != wantStatus || response.Body.String() != wantBody || !reflect.DeepEqual(headers, wantHeaders) {
				t.Fatalf("404 differs: status/body/headers = %d %q %v; want %d %q %v", response.Code, response.Body.String(), headers, wantStatus, wantBody, wantHeaders)
			}
		})
	}
	if environment.objects.Gets() != 0 {
		t.Fatalf("blob Gets = %d; want zero for every uniform 404", environment.objects.Gets())
	}
}

type bundleLookupSpy struct {
	store.Store
	getVersionCalls int
	stopsForCalls   int
}

func (s *bundleLookupSpy) GetVersion(ctx context.Context, issuer domain.Issuer, tenant domain.Tenant, name domain.QualifiedName, hash domain.SkillHash) (domain.Version, error) {
	s.getVersionCalls++
	return s.Store.GetVersion(ctx, issuer, tenant, name, hash)
}

func (s *bundleLookupSpy) StopsFor(ctx context.Context, issuer domain.Issuer, tenant domain.Tenant, name domain.QualifiedName) ([]domain.Stop, error) {
	s.stopsForCalls++
	return s.Store.StopsFor(ctx, issuer, tenant, name)
}

func TestBundleInvisibleStoppedIs404(t *testing.T) {
	spy := &bundleLookupSpy{Store: memstore.New()}
	environment := newBundleEnvironment(t, bundleOptions{store: spy})
	version := environment.addVersion(t, testIssuer, testTenant, "space/"+otherSpace+"/stopped", domain.VersionApproved, contractBundle(t, "01-minimal"))
	environment.stop(t, testIssuer, testTenant, version)
	response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(version.Name, version.Hash), environment.token(t, "appa", nil))
	requireBundleError(t, response, http.StatusNotFound, "not_found")
	if spy.getVersionCalls != 0 || spy.stopsForCalls != 0 || environment.objects.Gets() != 0 {
		t.Fatalf(
			"invisible request made GetVersion calls = %d, StopsFor calls = %d and blob Gets = %d; want zero",
			spy.getVersionCalls, spy.stopsForCalls, environment.objects.Gets(),
		)
	}
}

func TestBundleSupersededStillServed(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{})
	oldData, newData := contractBundle(t, "01-minimal"), contractBundle(t, "02-scripts")
	oldVersion := environment.addVersion(t, testIssuer, testTenant, "org/superseded", domain.VersionApproved, oldData)
	environment.addVersion(t, testIssuer, testTenant, "org/superseded", domain.VersionApproved, newData)
	response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(oldVersion.Name, oldVersion.Hash), environment.token(t, "appa", nil))
	requireBundleOK(t, response)
	if !bytes.Equal(response.Body.Bytes(), oldData) {
		t.Fatal("superseded response was not exactly the requested version's verified bytes")
	}
}

func TestBundleRecomputesHash(t *testing.T) {
	var logs bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	environment := newBundleEnvironment(t, bundleOptions{logger: logger, maxConcurrent: 1})
	data, tampered := contractBundle(t, "01-minimal"), contractBundle(t, "02-scripts")
	version := environment.addVersion(t, testIssuer, testTenant, "org/canary-zq7x", domain.VersionApproved, data)
	environment.objects.Replace(blob.KeyFor(testIssuer, version.Hash), tampered)
	token := environment.token(t, "appa", nil)
	path := bundlePath(version.Name, version.Hash)
	response := environment.request(context.Background(), http.MethodGet, "appa", path, token)
	requireBundleError(t, response, http.StatusInternalServerError, "internal")
	if bytes.Contains(response.Body.Bytes(), tampered) {
		t.Fatal("tampered bundle bytes appeared in the error response")
	}
	output := logs.String()
	for _, forbidden := range []string{string(version.Name), string(version.Hash), path, token, string(testTenant), "agent-runtime:test-eu-1", testSpace} {
		if strings.Contains(output, forbidden) {
			t.Errorf("integrity logs contain forbidden request or claim content %q:\n%s", forbidden, output)
		}
	}
	if !strings.Contains(output, "app=appa") || !strings.Contains(output, "outcome=integrity") {
		t.Errorf("integrity log lacks app and outcome=integrity:\n%s", output)
	}

	// The same maxConcurrent=1 handler must serve after an integrity error.
	environment.objects.Replace(blob.KeyFor(testIssuer, version.Hash), data)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	afterError := environment.request(ctx, http.MethodGet, "appa", path, environment.token(t, "appa", nil))
	requireBundleOK(t, afterError)
	if !bytes.Equal(afterError.Body.Bytes(), data) {
		t.Fatal("request after integrity failure did not serve the restored verified bytes")
	}
}

func TestBundleServesVerifiedBytes(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{})
	version := environment.addVersion(t, testIssuer, testTenant, "org/verified", domain.VersionApproved, contractBundle(t, "01-minimal"))
	for request := 1; request <= 2; request++ {
		response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(version.Name, version.Hash), environment.token(t, "appa", nil))
		requireBundleOK(t, response)
		if got := environment.objects.Gets(); got != request {
			t.Fatalf("blob Gets after request %d = %d; want %d", request, got, request)
		}
	}
}

func TestBundleQueryStringRefused(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{})
	path := bundlePath("org/absent", fixture01Digest) + "?message=refused"
	response := environment.request(context.Background(), http.MethodGet, "appa", path, environment.token(t, "appa", nil))
	requireBundleError(t, response, http.StatusBadRequest, "invalid_argument")
}

func TestBundlePostRefused(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{})
	response := environment.request(context.Background(), http.MethodPost, "appa", bundlePath("org/absent", fixture01Digest), environment.token(t, "appa", nil))
	requireBundleError(t, response, http.StatusMethodNotAllowed, "method_not_allowed")
	if got := response.Header().Get("Allow"); got != http.MethodGet {
		t.Errorf("Allow = %q; want GET", got)
	}
}

type contextCheckingStore struct {
	store.Store
}

func (s *contextCheckingStore) AppendDeliveryAudit(ctx context.Context, entry store.DeliveryAudit) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return s.Store.AppendDeliveryAudit(ctx, entry)
}

type stopNotifier struct {
	store.Store
	called chan struct{}
}

func (s *stopNotifier) StopsFor(ctx context.Context, issuer domain.Issuer, tenant domain.Tenant, name domain.QualifiedName) ([]domain.Stop, error) {
	stops, err := s.Store.StopsFor(ctx, issuer, tenant, name)
	s.called <- struct{}{}
	return stops, err
}

type gatedBlobs struct {
	inner   blob.Store
	mu      sync.Mutex
	armed   bool
	entered chan struct{}
	release chan struct{}
	once    sync.Once
}

func newGatedBlobs(t *testing.T, inner blob.Store) *gatedBlobs {
	t.Helper()
	gate := &gatedBlobs{inner: inner, entered: make(chan struct{}, 8), release: make(chan struct{})}
	t.Cleanup(gate.releaseAll)
	return gate
}

func (g *gatedBlobs) Put(ctx context.Context, key blob.Key, data []byte) error {
	return g.inner.Put(ctx, key, data)
}

func (g *gatedBlobs) Ping(ctx context.Context) error { return g.inner.Ping(ctx) }

func (g *gatedBlobs) arm() {
	g.mu.Lock()
	g.armed = true
	g.mu.Unlock()
}

func (g *gatedBlobs) releaseAll() { g.once.Do(func() { close(g.release) }) }

func (g *gatedBlobs) Get(ctx context.Context, key blob.Key) ([]byte, error) {
	g.mu.Lock()
	armed := g.armed
	g.mu.Unlock()
	if armed {
		g.entered <- struct{}{}
		select {
		case <-g.release:
		case <-ctx.Done():
			return nil, ctx.Err()
		}
	}
	return g.inner.Get(ctx, key)
}

func TestBundleConcurrencyCap(t *testing.T) {
	baseStore := memstore.New()
	notifier := &stopNotifier{Store: baseStore, called: make(chan struct{}, 8)}
	objects := memblob.New()
	gate := newGatedBlobs(t, objects)
	environment := newBundleEnvironment(t, bundleOptions{store: notifier, blobs: gate, maxConcurrent: 1})
	version := environment.addVersion(t, testIssuer, testTenant, "org/concurrent", domain.VersionApproved, contractBundle(t, "01-minimal"))
	token := environment.token(t, "appa", nil)
	path := bundlePath(version.Name, version.Hash)
	requireBundleOK(t, environment.request(context.Background(), http.MethodGet, "appa", path, token))
	<-notifier.called // warm-up
	gate.arm()

	firstCtx, stopFirst := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopFirst()
	first := environment.start(firstCtx, http.MethodGet, "appa", path, token)
	select {
	case <-gate.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not enter the blob store")
	}
	<-notifier.called // first holder
	secondCtx, stopSecond := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopSecond()
	second := environment.start(secondCtx, http.MethodGet, "appa", path, token)
	select {
	case <-notifier.called: // second request is now waiting for the semaphore
	case <-time.After(3 * time.Second):
		t.Fatal("second request did not reach the concurrency gate")
	}
	select {
	case <-gate.entered:
		t.Fatal("second request entered the blob store while the first held the only slot")
	case response := <-second:
		t.Fatalf("second request finished before the first released the slot: %d", response.Code)
	case <-time.After(100 * time.Millisecond):
	}
	gate.releaseAll()
	requireBundleOK(t, awaitBundle(t, first))
	requireBundleOK(t, awaitBundle(t, second))
}

type blobEntrySpy struct {
	inner   blob.Store
	entered chan struct{}
}

func (s *blobEntrySpy) Put(ctx context.Context, key blob.Key, data []byte) error {
	return s.inner.Put(ctx, key, data)
}

func (s *blobEntrySpy) Ping(ctx context.Context) error { return s.inner.Ping(ctx) }

func (s *blobEntrySpy) Get(ctx context.Context, key blob.Key) ([]byte, error) {
	s.entered <- struct{}{}
	return s.inner.Get(ctx, key)
}

type gatedResponseWriter struct {
	header      http.Header
	status      int
	body        bytes.Buffer
	entered     chan struct{}
	release     chan struct{}
	enteredOnce sync.Once
	releaseOnce sync.Once
}

func newGatedResponseWriter(t *testing.T) *gatedResponseWriter {
	t.Helper()
	writer := &gatedResponseWriter{header: http.Header{}, entered: make(chan struct{}), release: make(chan struct{})}
	t.Cleanup(writer.releaseWrite)
	return writer
}

func (w *gatedResponseWriter) Header() http.Header { return w.header }

func (w *gatedResponseWriter) SetWriteDeadline(time.Time) error { return nil }

func (w *gatedResponseWriter) WriteHeader(status int) {
	if w.status == 0 {
		w.status = status
	}
}

func (w *gatedResponseWriter) Write(data []byte) (int, error) {
	w.enteredOnce.Do(func() { close(w.entered) })
	<-w.release
	return w.body.Write(data)
}

func (w *gatedResponseWriter) releaseWrite() { w.releaseOnce.Do(func() { close(w.release) }) }

func waitForSignal(t *testing.T, signal <-chan struct{}, description string) {
	t.Helper()
	select {
	case <-signal:
	case <-time.After(3 * time.Second):
		t.Fatalf("timed out waiting for %s", description)
	}
}

func TestBundleSlotHeldUntilBodyWritten(t *testing.T) {
	registry := &stopNotifier{Store: memstore.New(), called: make(chan struct{}, 4)}
	objects := memblob.New()
	entrySpy := &blobEntrySpy{inner: objects, entered: make(chan struct{}, 4)}
	environment := newBundleEnvironment(t, bundleOptions{store: registry, blobs: entrySpy, maxConcurrent: 1})
	data := contractBundle(t, "01-minimal")
	version := environment.addVersion(t, testIssuer, testTenant, "org/slow-client", domain.VersionApproved, data)
	token := environment.token(t, "appa", nil)
	path := bundlePath(version.Name, version.Hash)
	handler := environment.handlers["appa"]
	writer := newGatedResponseWriter(t)

	firstCtx, stopFirst := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopFirst()
	firstRequest := httptest.NewRequestWithContext(firstCtx, http.MethodGet, "https://a.apphost.example.eu"+path, nil)
	firstRequest.Header.Set("Authorization", "Bearer "+token)
	firstDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(writer, firstRequest)
		close(firstDone)
	}()
	waitForSignal(t, writer.entered, "the first response body write")
	waitForSignal(t, registry.called, "the first stop lookup")
	waitForSignal(t, entrySpy.entered, "the first blob read")

	secondRecorder := httptest.NewRecorder()
	secondWriter := &deadlineResponseRecorder{ResponseRecorder: secondRecorder}
	secondCtx, stopSecond := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopSecond()
	secondRequest := httptest.NewRequestWithContext(secondCtx, http.MethodGet, "https://a.apphost.example.eu"+path, nil)
	secondRequest.Header.Set("Authorization", "Bearer "+token)
	secondDone := make(chan struct{})
	go func() {
		handler.ServeHTTP(secondWriter, secondRequest)
		close(secondDone)
	}()
	waitForSignal(t, registry.called, "the second stop lookup")
	select {
	case <-entrySpy.entered:
		t.Fatal("a request entered the blob store before the first body write returned")
	case <-secondDone:
		t.Fatal("the second request finished before the first body write returned")
	case <-time.After(100 * time.Millisecond):
	}
	if got := objects.Gets(); got != 1 {
		t.Fatalf("blob Gets while first Write blocks = %d; want only the first request's read", got)
	}

	writer.releaseWrite()
	waitForSignal(t, firstDone, "the first handler return")
	if writer.status != http.StatusOK || !bytes.Equal(writer.body.Bytes(), data) {
		t.Fatalf("first response = status %d, body matches = %v; want 200 and the verified bytes", writer.status, bytes.Equal(writer.body.Bytes(), data))
	}
	waitForSignal(t, secondDone, "the second handler return")
	requireBundleOK(t, secondRecorder)
	if !bytes.Equal(secondRecorder.Body.Bytes(), data) || objects.Gets() != 2 {
		t.Fatalf("second response body matches = %v, blob Gets = %d; want verified bytes and two reads", bytes.Equal(secondRecorder.Body.Bytes(), data), objects.Gets())
	}
}

func TestBundleCancelWhileWaitingReleasesSlot(t *testing.T) {
	baseStore := memstore.New()
	notifier := &stopNotifier{Store: baseStore, called: make(chan struct{}, 8)}
	contextStore := &contextCheckingStore{Store: notifier}
	objects := memblob.New()
	gate := newGatedBlobs(t, objects)
	environment := newBundleEnvironment(t, bundleOptions{store: contextStore, blobs: gate, maxConcurrent: 1})
	version := environment.addVersion(t, testIssuer, testTenant, "org/cancel-wait", domain.VersionApproved, contractBundle(t, "01-minimal"))
	token := environment.token(t, "appa", nil)
	path := bundlePath(version.Name, version.Hash)
	requireBundleOK(t, environment.request(context.Background(), http.MethodGet, "appa", path, token))
	<-notifier.called // warm-up
	gate.arm()

	firstCtx, stopFirst := context.WithTimeout(context.Background(), 3*time.Second)
	defer stopFirst()
	first := environment.start(firstCtx, http.MethodGet, "appa", path, token)
	select {
	case <-gate.entered:
	case <-time.After(3 * time.Second):
		t.Fatal("first request did not take the semaphore slot")
	}
	<-notifier.called // first holder

	waitingCtx, cancelWaiting := context.WithCancel(context.Background())
	waiting := environment.start(waitingCtx, http.MethodGet, "appa", path, token)
	select {
	case <-notifier.called: // cancelled request is now waiting for the semaphore
	case <-time.After(3 * time.Second):
		t.Fatal("cancellable request did not reach the concurrency gate")
	}
	cancelWaiting()
	cancelled := awaitBundle(t, waiting)
	requireBundleError(t, cancelled, http.StatusInternalServerError, "internal")
	audits, err := environment.store.DeliveryAudits(context.Background(), testIssuer)
	if err != nil || len(audits) != 2 || audits[1].Outcome != "internal" {
		t.Fatalf("audits after cancelled request = %+v, %v; want warm-up ok and exactly one internal audit", audits, err)
	}
	cancelAudit := audits[1]
	if cancelAudit.Tenant != "" || cancelAudit.Deployment != "" || cancelAudit.Sub != "" || cancelAudit.Thread != "" ||
		cancelAudit.MJTI != "" || cancelAudit.JTI != "" || cancelAudit.Scope != "" || cancelAudit.SkillName != "" || cancelAudit.SkillHash != "" {
		t.Fatalf("cancelled request audit contains a claim, name or hash: %+v", cancelAudit)
	}
	select {
	case <-gate.entered:
		t.Fatal("cancelled request took the semaphore slot")
	default:
	}

	gate.releaseAll()
	requireBundleOK(t, awaitBundle(t, first))
	laterCtx, stopLater := context.WithTimeout(context.Background(), 2*time.Second)
	defer stopLater()
	later := environment.start(laterCtx, http.MethodGet, "appa", path, token)
	requireBundleOK(t, awaitBundle(t, later))
}

func TestBundleUnauthenticatedCreatesNoLimiterKeys(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{
		limits: map[ratelimit.Scope]ratelimit.Limits{
			ratelimit.ScopeFetch: {PerRun: 2, PerThread: 2, PerTenant: 2, PerRuntime: 2},
		},
		maxKeys: 4,
	})
	version := environment.addVersion(t, testIssuer, testTenant, "org/authenticated", domain.VersionApproved, contractBundle(t, "01-minimal"))
	path := bundlePath(version.Name, version.Hash)
	foreignClaims := func(claims map[string]any) {
		claims["iss"] = environment.runtime.DeploymentID
		claims["tenant"] = "org_foreign"
		claims["thread"] = "thr_foreign"
		claims["mjti"] = "msg_foreign"
	}
	untrusted := environment.rogue.Mint(t, environment.app(t, "appa"), string(ratelimit.ScopeFetch), foreignClaims)
	header, validLookingClaims := environment.runtime.TokenParts(t, environment.app(t, "appa"), string(ratelimit.ScopeFetch), nil)
	badSignature := environment.rogue.Sign(t, header, validLookingClaims)
	for _, refusal := range []struct {
		name  string
		token string
	}{
		{name: "absent"},
		{name: "malformed", token: "not-a-jwt"},
		{name: "untrusted key with foreign buckets", token: untrusted},
		{name: "bad signature over valid-looking claims", token: badSignature},
	} {
		t.Run(refusal.name, func(t *testing.T) {
			response := environment.request(context.Background(), http.MethodGet, "appa", path, refusal.token)
			requireBundleError(t, response, http.StatusUnauthorized, "unauthenticated")
			if got := environment.limiter.RefusedAtCap(); got != 0 {
				t.Fatalf("RefusedAtCap = %d; want zero", got)
			}
		})
	}
	response := environment.request(context.Background(), http.MethodGet, "appa", path, environment.token(t, "appa", nil))
	requireBundleOK(t, response)
	if got := environment.limiter.RefusedAtCap(); got != 0 {
		t.Fatalf("RefusedAtCap after valid GET = %d; want zero", got)
	}
}

func TestBundleGetNeverCrossesTenant(t *testing.T) {
	environment := newBundleEnvironment(t, bundleOptions{})
	version := environment.addVersion(t, testIssuer, testTenant, "org/x", domain.VersionApproved, contractBundle(t, "01-minimal"))
	foreignToken := environment.token(t, "appa", func(claims map[string]any) { claims["tenant"] = string(otherTenant) })
	response := environment.request(context.Background(), http.MethodGet, "appa", bundlePath(version.Name, version.Hash), foreignToken)
	requireBundleError(t, response, http.StatusNotFound, "not_found")
	absent := environment.request(context.Background(), http.MethodGet, "appa", bundlePath("org/unknown", fixture01Digest), foreignToken)
	requireBundleError(t, absent, http.StatusNotFound, "not_found")
	if response.Body.String() != absent.Body.String() || response.Code != absent.Code {
		t.Fatalf("another tenant's version differs from unknown: %d %q versus %d %q", response.Code, response.Body.String(), absent.Code, absent.Body.String())
	}
	if got := environment.objects.Gets(); got != 0 {
		t.Fatalf("cross-tenant requests made %d blob Gets; want zero", got)
	}
}

func TestSkillHashFixturesUnchanged(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join(bundleFixturesDir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var expected struct {
		Fixtures []struct {
			Path   string `json:"path"`
			Expect struct {
				Hash string `json:"hash"`
			} `json:"expect"`
		} `json:"fixtures"`
	}
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatal(err)
	}
	checked := 0
	for _, fixture := range expected.Fixtures {
		name := strings.TrimSuffix(fixture.Path, "/")
		if name != "01-minimal" && name != "02-scripts" && name != "03-nested" {
			continue
		}
		t.Run(name, func(t *testing.T) {
			result, _, err := blob.VerifiedPut(context.Background(), memblob.New(), testIssuer, contractBundle(t, name))
			if err != nil {
				t.Fatalf("VerifiedPut: %v", err)
			}
			if result.Hash != fixture.Expect.Hash {
				t.Errorf("published hash = %q; want expected.json %q", result.Hash, fixture.Expect.Hash)
			}
		})
		checked++
	}
	if checked != 3 {
		t.Fatalf("checked %d fixture hashes; want three", checked)
	}
}
