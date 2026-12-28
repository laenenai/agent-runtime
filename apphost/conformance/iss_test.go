package conformance_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/memblob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/server"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/memstore"
	"github.com/laenenai/agent-runtime/apphost/store/postgres/pgtest"
	skillsv1 "github.com/laenenai/agent-runtime/sdk/go/gen/app/skills/v1"
)

func TestServeEndToEnd(t *testing.T) {
	forEachStore(t, func(t *testing.T, registryStore store.Store) {
		lab := newLab(t, "")
		running := lab.start([]string{"appa"}, true, startOptions{store: registryStore, blobs: memblob.New()})
		runE2EFlow(t, running)
	})
}

func TestRunWithPostgresAndSeaweedFS(t *testing.T) {
	if testing.Short() {
		t.Skip("Postgres and SeaweedFS end-to-end test requires containers")
	}
	lab := newLab(t, "")
	s3Config := newSeaweedConfig(t)
	running := lab.start([]string{"appa"}, true, startOptions{databaseURL: pgtest.New(t), s3: &s3Config})
	runE2EFlow(t, running)
}

func TestIssuerSeparation(t *testing.T) {
	forEachStore(t, func(t *testing.T, registryStore store.Store) {
		lab := newLab(t, "")
		objects := memblob.New()
		running := lab.start([]string{"appa", "appb"}, true, startOptions{store: registryStore, blobs: objects})
		const name = "org/shared-name"
		skillA := running.seedSkill("appa", name, "shared description", []string{"builtin/appa"}, false)
		bundleB := minimalBundle(t)
		requireWireStatus(t, running.publish("operator", "appb", name, "shared description", skillA.hash, bundleB), http.StatusOK)

		tokenB := lab.token("appb", "skills.status", sharedMJTI, nil)
		pending, err := running.status("appb", tokenB, name, skillA.hash)
		if err != nil || len(pending.Skills) != 0 {
			t.Fatalf("B pending status = %v, %v; want omission", pending, err)
		}
		fetchB := lab.token("appb", "skills.fetch", sharedMJTI, nil)
		requireWireStatus(t, running.bundle("appb", fetchB, name, skillA.hash), http.StatusNotFound)
		searchB := lab.token("appb", "skills.search", sharedMJTI, nil)
		matches, err := running.search("appb", searchB, "shared", "")
		if err != nil || len(matches.Hits) != 0 {
			t.Fatalf("B pending search = %v, %v; want empty", matches, err)
		}

		beforeBDecision, err := registryStore.AdminAudit(t.Context(), domain.Issuer(lab.apps["appa"].Issuer))
		if err != nil {
			t.Fatalf("read A audit: %v", err)
		}
		requireWireStatus(t, running.approve("operator", "appb", name, skillA.hash, []string{"builtin/appb"}, false), http.StatusOK)
		afterBDecision, err := registryStore.AdminAudit(t.Context(), domain.Issuer(lab.apps["appa"].Issuer))
		if err != nil || len(afterBDecision) != len(beforeBDecision) {
			t.Fatalf("B decision changed A audit: before %d, after %d, err %v", len(beforeBDecision), len(afterBDecision), err)
		}
		tokenA := lab.token("appa", "skills.status", sharedMJTI, nil)
		statusA, err := running.status("appa", tokenA, name, skillA.hash)
		if err != nil || len(statusA.Skills) != 1 || len(statusA.Skills[0].Policy.Tools) != 1 || statusA.Skills[0].Policy.Tools[0] != "builtin/appa" {
			t.Fatalf("A status/policy = %v, %v", statusA, err)
		}
		statusB, err := running.status("appb", tokenB, name, skillA.hash)
		if err != nil || len(statusB.Skills) != 1 || len(statusB.Skills[0].Policy.Tools) != 1 || statusB.Skills[0].Policy.Tools[0] != "builtin/appb" {
			t.Fatalf("B status/policy = %v, %v", statusB, err)
		}

		requireWireStatus(t, running.stopSkill("operator", "appa", name, skillA.hash), http.StatusOK)
		statusB, err = running.status("appb", tokenB, name, skillA.hash)
		if err != nil || len(statusB.Skills) != 1 || statusB.Skills[0].State != skillsv1.SkillState_STATE_ACTIVE {
			t.Fatalf("A stop affected B: %v, %v", statusB, err)
		}
		keyA := blob.KeyFor(domain.Issuer(lab.apps["appa"].Issuer), domain.SkillHash(skillA.hash)).String()
		keyB := blob.KeyFor(domain.Issuer(lab.apps["appb"].Issuer), domain.SkillHash(skillA.hash)).String()
		if keyA == keyB {
			t.Fatal("A and B share a bundle blob key")
		}

		// AH-ISS-1 also observes bucket separation through the real listener.
		const exhaustedMJTI = "mjti-exhaust-shared"
		for i := 0; i < 30; i++ {
			token := lab.token("appa", "skills.status", exhaustedMJTI, nil)
			if _, err := running.status("appa", token, name, skillA.hash); err != nil {
				t.Fatalf("A per-run call %d: %v", i+1, err)
			}
		}
		refused := lab.token("appa", "skills.status", exhaustedMJTI, nil)
		if _, err := running.status("appa", refused, name, skillA.hash); connect.CodeOf(err) != connect.CodeResourceExhausted {
			t.Fatalf("A's 31st per-run call error = %v, want resource_exhausted", err)
		}
		admitted := lab.token("appb", "skills.status", exhaustedMJTI, nil)
		if _, err := running.status("appb", admitted, name, skillA.hash); err != nil {
			t.Fatalf("A's exhausted mjti refused B's identical mjti: %v", err)
		}
	})
}

func TestRateLimitMaxKeysReachesListener(t *testing.T) {
	for _, tc := range []struct {
		cap         int
		thirdAdmits bool
	}{{cap: 5, thirdAdmits: false}, {cap: 6, thirdAdmits: true}} {
		t.Run(fmt.Sprintf("cap_%d", tc.cap), func(t *testing.T) {
			lab := newLab(t, "")
			running := lab.start([]string{"appa"}, true, startOptions{rateLimitMaxKeys: tc.cap})
			// ratelimit.go creates four buckets (run, thread, tenant and deployment)
			// for the first call. Reusing the same tenant, thread and deployment means
			// each further distinct mjti adds exactly one bucket: 4, then 5, then 6.
			for index, mjti := range []string{"mjti-cap-one", "mjti-cap-two", "mjti-cap-three"} {
				token := lab.token("appa", "skills.status", mjti, nil)
				_, err := running.status("appa", token, "org/cap", minimalHash)
				if index < 2 && err != nil {
					t.Fatalf("call %d with cap %d: %v", index+1, tc.cap, err)
				}
				if index == 2 && tc.thirdAdmits && err != nil {
					t.Fatalf("third distinct mjti refused with room for all six buckets: %v", err)
				}
				if index == 2 && !tc.thirdAdmits && connect.CodeOf(err) != connect.CodeResourceExhausted {
					t.Fatalf("third distinct mjti at cap five error = %v, want 429/resource_exhausted", err)
				}
			}
		})
	}
}

func TestIssuerRemoval(t *testing.T) {
	forEachStore(t, func(t *testing.T, registryStore store.Store) {
		lab := newLab(t, "")
		objects := memblob.New()
		first := lab.start([]string{"appa", "appb"}, true, startOptions{store: registryStore, blobs: objects})
		skill := first.seedSkill("appa", "org/restart", "restart durable", []string{"builtin/a"}, false)
		if err := first.stop(10 * time.Second); err != nil {
			t.Fatalf("stop first RunWith: %v", err)
		}

		second := lab.start([]string{"appa"}, false, startOptions{store: registryStore, blobs: objects})
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+second.addrs.App+"/", nil)
		if err != nil {
			t.Fatal(err)
		}
		response, err := second.appClient("appb").Do(request)
		if response != nil {
			_ = response.Body.Close()
		}
		if err == nil {
			t.Fatal("B's removed SNI unexpectedly completed a TLS handshake")
		} else if !strings.Contains(err.Error(), "tls") && !strings.Contains(err.Error(), "handshake") {
			t.Fatalf("B's removed SNI error = %v, want TLS handshake refusal", err)
		}
		token := lab.token("appa", "skills.status", sharedMJTI, nil)
		status, err := second.status("appa", token, skill.name, skill.hash)
		if err != nil || len(status.Skills) != 1 || status.Skills[0].State != 1 {
			t.Fatalf("A after removal = %v, %v", status, err)
		}
		fetch := lab.token("appa", "skills.fetch", sharedMJTI, nil)
		bundle := second.bundle("appa", fetch, skill.name, skill.hash)
		requireWireStatus(t, bundle, http.StatusOK)
		if !bytes.Equal(bundle.body, skill.bundle) {
			t.Fatal("A's bundle changed after B was removed")
		}

		lab.writeConfig([]string{"appa"}, true)
		lab.keepRemovedBGrant()
		settings := &config.Settings{
			AppsFile: lab.appsFile, AdminsFile: lab.adminsFile,
			Listen: "127.0.0.1:0", AdminListen: "127.0.0.1:0", HealthListen: "127.0.0.1:0",
			AdminTLSCertFile: lab.adminCertFile, AdminTLSKeyFile: lab.adminKeyFile,
			BlobBackend: "fs", BlobDir: t.TempDir(), MaxConcurrentBundles: 1, RateLimitMaxKeys: 10,
		}
		ctx, cancel = context.WithCancel(context.Background())
		defer cancel()
		runErr := make(chan error, 1)
		go func() {
			runErr <- server.RunWith(ctx, settings, slog.Default(), server.Overrides{Store: registryStore, Blobs: objects}, nil)
		}()
		select {
		case err := <-runErr:
			if !errors.Is(err, config.ErrInvalidConfig) {
				t.Fatalf("restart with stale B grants error = %v, want ErrInvalidConfig", err)
			}
		case <-time.After(10 * time.Second):
			t.Fatal("restart with stale B grants did not fail closed")
		}
	})
}

func TestAdminCrossApp(t *testing.T) {
	lab := newLab(t, "")
	running := lab.start([]string{"appa", "appb"}, true, startOptions{})
	running.enrollPublisher("appb")
	locator := map[string]any{"app": "appb", "tenant": sharedTenant, "name": "org/a-only", "hash": minimalHash}
	tests := []struct {
		name string
		call func() wireResponse
	}{
		{"enroll", func() wireResponse {
			return running.admin("a-only", "/admin/v1/publisher-keys/enroll", map[string]any{"app": "appb", "public_key": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"})
		}},
		{"revoke", func() wireResponse {
			return running.admin("a-only", "/admin/v1/publisher-keys/revoke", map[string]any{"app": "appb", "key_id": "pk_00000000000000000000000000000000"})
		}},
		{"publish", func() wireResponse {
			return running.publish("a-only", "appb", "org/a-only", "cross-app", minimalHash, minimalBundle(t))
		}},
		{"approve", func() wireResponse {
			return running.approve("a-only", "appb", "org/a-only", minimalHash, []string{}, false)
		}},
		{"reject", func() wireResponse { return running.admin("a-only", "/admin/v1/reject", locator) }},
		{"retire", func() wireResponse { return running.admin("a-only", "/admin/v1/retire", locator) }},
		{"stop", func() wireResponse { return running.stopSkill("a-only", "appb", "org/a-only", minimalHash) }},
		{"resume", func() wireResponse { return running.admin("a-only", "/admin/v1/resume", locator) }},
		{"versions", func() wireResponse {
			return running.admin("a-only", "/admin/v1/versions", map[string]any{"app": "appb", "tenant": sharedTenant, "name": "org/a-only"})
		}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			response := test.call()
			requireWireStatus(t, response, http.StatusForbidden)
			if string(response.body) != `{"code":"permission_denied"}` {
				t.Fatalf("cross-app body = %q", response.body)
			}
		})
	}
}

func TestStartupErrorsHideTLSPaths(t *testing.T) {
	for _, target := range []string{"app", "admin"} {
		t.Run(target, func(t *testing.T) {
			lab := newLab(t, "")
			certPath := t.TempDir() + "/canary-" + target + "-tls.crt"
			keyPath := t.TempDir() + "/canary-" + target + "-tls.key"
			if target == "app" {
				app := lab.apps["appa"]
				app.TLSCertFile, app.TLSKeyFile = certPath, keyPath
				lab.apps["appa"] = app
			}
			lab.writeConfig([]string{"appa"}, true)
			settings := lab.validSettings()
			if target == "admin" {
				settings.AdminTLSCertFile, settings.AdminTLSKeyFile = certPath, keyPath
			}
			ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
			defer cancel()
			err := server.RunWith(ctx, settings, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Overrides{
				Store: memstore.New(), Blobs: memblob.New(), JWKSClient: lab.runtime.HTTPClient(),
			}, nil)
			if err == nil {
				t.Fatal("RunWith accepted missing TLS key pair files")
			}
			if !errors.Is(err, config.ErrInvalidConfig) {
				t.Fatalf("startup error = %v, want ErrInvalidConfig", err)
			}
			for _, canary := range []string{certPath, keyPath, "canary-" + target + "-tls.crt", "canary-" + target + "-tls.key"} {
				if strings.Contains(err.Error(), canary) {
					t.Errorf("startup error exposes configured TLS path content")
				}
			}
		})
	}
}

type failingStorePing struct{ store.Store }

func (failingStorePing) Ping(context.Context) error { return errors.New("test store unavailable") }

type failingBlobPing struct{ blob.Store }

func (failingBlobPing) Ping(context.Context) error { return errors.New("test blobs unavailable") }

func TestReadyzChecksStoreAndBlobs(t *testing.T) {
	tests := []struct {
		name   string
		store  store.Store
		blobs  blob.Store
		status int
	}{
		{name: "both_ready", store: memstore.New(), blobs: memblob.New(), status: http.StatusOK},
		{name: "store_fails_alone", store: failingStorePing{Store: memstore.New()}, blobs: memblob.New(), status: http.StatusServiceUnavailable},
		{name: "blobs_fail_alone", store: memstore.New(), blobs: failingBlobPing{Store: memblob.New()}, status: http.StatusServiceUnavailable},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			lab := newLab(t, "")
			running := lab.start([]string{"appa"}, true, startOptions{store: test.store, blobs: test.blobs})
			requireWireStatus(t, running.health("/readyz"), test.status)
		})
	}
}

type blockingBlob struct {
	blob.Store
	started chan struct{}
	release chan struct{}
	once    sync.Once
}

func (b *blockingBlob) Get(ctx context.Context, key blob.Key) ([]byte, error) {
	b.once.Do(func() { close(b.started) })
	select {
	case <-b.release:
		return b.Store.Get(ctx, key)
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func freeTCPAddress(t *testing.T) string {
	t.Helper()
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve listener address: %v", err)
	}
	address := listener.Addr().String()
	_ = listener.Close()
	return address
}

func waitForListener(t *testing.T, address string, done <-chan error) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for time.Now().Before(deadline) {
		ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
		connection, err := (&net.Dialer{}).DialContext(ctx, "tcp", address)
		cancel()
		if err == nil {
			_ = connection.Close()
			return
		}
		select {
		case err := <-done:
			t.Fatalf("server stopped before opening listeners: %v", err)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatal("listeners did not open within 15s")
}

func TestCancellationBeforeReadyHandoffIsGraceful(t *testing.T) {
	objects := &blockingBlob{Store: memblob.New(), started: make(chan struct{}), release: make(chan struct{})}
	lab := newLab(t, "")
	lab.writeConfig([]string{"appa"}, true)
	settings := lab.validSettings()
	addrs := server.Addrs{App: freeTCPAddress(t), Admin: freeTCPAddress(t), Health: freeTCPAddress(t)}
	settings.Listen, settings.AdminListen, settings.HealthListen = addrs.App, addrs.Admin, addrs.Health
	pending := &running{t: t, lab: lab, addrs: addrs}
	ctx, cancel := context.WithCancel(context.Background())
	release := sync.OnceFunc(func() { close(objects.release) })
	t.Cleanup(func() { cancel(); release() })
	done := make(chan error, 1)
	ready := make(chan server.Addrs) // deliberately unbuffered and never received.
	go func() {
		done <- server.RunWith(ctx, settings, slog.New(slog.NewTextHandler(io.Discard, nil)), server.Overrides{
			Store: memstore.New(), Blobs: objects, JWKSClient: lab.runtime.HTTPClient(), Now: time.Now,
		}, ready)
	}()
	waitForListener(t, addrs.Health, done)
	skill := pending.seedSkill("appa", "org/pre-ready", "pre-ready cancellation", []string{}, false)
	token := lab.token("appa", "skills.fetch", sharedMJTI, nil)
	type fetchResult struct {
		response wireResponse
		err      error
	}
	bundleResult := make(chan fetchResult, 1)
	requestCtx, cancelRequest := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancelRequest()
	request, err := http.NewRequestWithContext(requestCtx, http.MethodGet, "https://"+addrs.App+"/skills/v1/bundles/org%2Fpre-ready/"+skill.hash, nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	go func() {
		response, err := pending.appClient("appa").Do(request)
		if err != nil {
			bundleResult <- fetchResult{err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		bundleResult <- fetchResult{response: wireResponse{status: response.StatusCode, body: body, header: response.Header.Clone(), tls: response.TLS}, err: readErr}
	}()
	select {
	case <-objects.started:
	case <-time.After(10 * time.Second):
		t.Fatal("pre-ready in-flight GET did not reach the blob read")
	}
	startStop := time.Now()
	cancel()
	select {
	case result := <-bundleResult:
		t.Fatalf("pre-ready GET finished before the read was released: %+v", result)
	case err := <-done:
		t.Fatalf("pre-ready cancellation returned before graceful shutdown: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	release()
	select {
	case result := <-bundleResult:
		if result.err != nil {
			t.Fatalf("pre-ready in-flight GET: %v", result.err)
		}
		requireWireStatus(t, result.response, http.StatusOK)
		if !bytes.Equal(result.response.body, skill.bundle) {
			t.Fatal("pre-ready in-flight GET changed bytes during shutdown")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pre-ready in-flight GET did not complete within 10s")
	}
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("pre-ready RunWith returned an error: %v", err)
		}
		if elapsed := time.Since(startStop); elapsed > 10*time.Second {
			t.Fatalf("pre-ready shutdown took %s, want within 10s", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("pre-ready RunWith did not finish shutdown within 10s")
	}
}

func TestGracefulShutdownCompletesBundleGET(t *testing.T) {
	objects := &blockingBlob{Store: memblob.New(), started: make(chan struct{}), release: make(chan struct{})}
	lab := newLab(t, "")
	running := lab.start([]string{"appa"}, true, startOptions{blobs: objects})
	skill := running.seedSkill("appa", "org/graceful", "graceful shutdown", []string{}, false)
	token := lab.token("appa", "skills.fetch", sharedMJTI, nil)
	type result struct {
		response wireResponse
		err      error
	}
	bundleResult := make(chan result, 1)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
		defer cancel()
		path := "/skills/v1/bundles/org%2Fgraceful/" + skill.hash
		request, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://"+running.addrs.App+path, nil)
		if err != nil {
			bundleResult <- result{err: err}
			return
		}
		request.Header.Set("Authorization", "Bearer "+token)
		response, err := running.appClient("appa").Do(request)
		if err != nil {
			bundleResult <- result{err: err}
			return
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		bundleResult <- result{response: wireResponse{status: response.StatusCode, body: body, header: response.Header.Clone(), tls: response.TLS}, err: readErr}
	}()
	select {
	case <-objects.started:
	case <-time.After(10 * time.Second):
		t.Fatal("bundle GET did not reach the blocking blob read")
	}
	startStop := time.Now()
	stopResult := make(chan error, 1)
	go func() { stopResult <- running.stop(12 * time.Second) }()
	select {
	case result := <-bundleResult:
		t.Fatalf("bundle GET completed before shutdown released the read: %+v", result)
	case err := <-stopResult:
		t.Fatalf("RunWith returned before the in-flight GET completed: %v", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(objects.release)
	select {
	case result := <-bundleResult:
		if result.err != nil {
			t.Fatalf("in-flight GET: %v", result.err)
		}
		requireWireStatus(t, result.response, http.StatusOK)
		if !bytes.Equal(result.response.body, skill.bundle) {
			t.Fatal("in-flight GET returned different bytes during shutdown")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("in-flight GET did not complete within 10s")
	}
	select {
	case err := <-stopResult:
		if err != nil {
			t.Fatalf("graceful RunWith return: %v", err)
		}
		if elapsed := time.Since(startStop); elapsed > 10*time.Second {
			t.Fatalf("graceful RunWith took %s, want within 10s", elapsed)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("RunWith did not return within 10s")
	}
}
