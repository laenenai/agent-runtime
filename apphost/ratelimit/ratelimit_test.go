package ratelimit_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/ratelimit"
)

const (
	testApp         = "appa"
	testDeployment  = "agent-runtime:test-eu-1"
	testTenant      = "org_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	testThread      = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R3"
	invalidIDCharID = "run 1" // a space cannot appear in a caller id
)

var testStart = time.Unix(1_700_000_000, 0).UTC()

// newClock returns a read-only clock over start and a function that advances
// it in place, so the limiter and the test share one clock.
func newClock(start time.Time) (now func() time.Time, advance func(time.Duration)) {
	current := start
	return func() time.Time { return current }, func(d time.Duration) { current = current.Add(d) }
}

func runKey(app, deployment, tenant, thread, mjti string) ratelimit.Key {
	return ratelimit.Key{App: app, Deployment: deployment, Tenant: tenant, Thread: thread, MJTI: mjti}
}

func TestDefaultsMatchContract(t *testing.T) {
	t.Parallel()

	want := map[ratelimit.Scope]ratelimit.Limits{
		ratelimit.ScopeStatus: {PerRun: 30, PerThread: 60, PerTenant: 1500, PerRuntime: 6000},
		ratelimit.ScopeSearch: {PerRun: 15, PerThread: 30, PerTenant: 300, PerRuntime: 1200},
		ratelimit.ScopeFetch:  {PerRun: 60, PerThread: 120, PerTenant: 1500, PerRuntime: 6000},
	}
	if len(ratelimit.Defaults) != len(want) {
		t.Fatalf("Defaults has %d scopes; want %d", len(ratelimit.Defaults), len(want))
	}
	for scope, limits := range want {
		got, ok := ratelimit.Defaults[scope]
		if !ok {
			t.Fatalf("Defaults is missing %s", scope)
		}
		if got != limits {
			t.Fatalf("Defaults[%s] = %+v; want %+v", scope, got, limits)
		}
	}
	if ratelimit.Window != 60*time.Second {
		t.Fatalf("Window = %s; want 60s", ratelimit.Window)
	}
}

func TestPerRunLimit(t *testing.T) {
	t.Parallel()

	now, advance := newClock(testStart)
	limiter := ratelimit.New(ratelimit.Defaults, now)
	key := runKey(testApp, testDeployment, testTenant, testThread, "run-1")

	for i := 1; i <= 30; i++ {
		if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); !ok {
			t.Fatalf("call %d refused; want the first 30 admitted", i)
		}
	}
	if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); ok {
		t.Fatal("the 31st call per run was admitted; want refused")
	}
	advance(ratelimit.Window)
	if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); !ok {
		t.Fatal("the call at +60s was refused; want the window to have slid")
	}
}

func TestPerThreadAcrossRuns(t *testing.T) {
	t.Parallel()

	now, _ := newClock(testStart)
	limiter := ratelimit.New(ratelimit.Defaults, now)

	for run := 1; run <= 4; run++ {
		key := runKey(testApp, testDeployment, testTenant, testThread, fmt.Sprintf("run-%d", run))
		for i := 1; i <= 15; i++ {
			if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); !ok {
				t.Fatalf("run %d call %d refused; want the first 60 of the thread admitted", run, i)
			}
		}
	}
	fifth := runKey(testApp, testDeployment, testTenant, testThread, "run-5")
	if ok, _ := limiter.Allow(ratelimit.ScopeStatus, fifth); ok {
		t.Fatal("the 61st call of the thread was admitted; want the per-thread bucket to refuse it")
	}
	// The thread bucket is the refusing one: another thread still has its allowance.
	other := fifth
	other.Thread = "thr_01JFQ7Z8K3M9X2C4V6B8N0P1R4"
	if ok, _ := limiter.Allow(ratelimit.ScopeStatus, other); !ok {
		t.Fatal("a call from another thread was refused; want admitted")
	}
}

func TestRefusalNotCounted(t *testing.T) {
	t.Parallel()

	now, _ := newClock(testStart)
	limiter := ratelimit.New(ratelimit.Defaults, now)
	first := runKey(testApp, testDeployment, testTenant, testThread, "run-1")

	for i := 1; i <= 30; i++ {
		if ok, _ := limiter.Allow(ratelimit.ScopeStatus, first); !ok {
			t.Fatalf("call %d refused; want admitted", i)
		}
	}
	for i := 0; i < 100; i++ {
		if ok, _ := limiter.Allow(ratelimit.ScopeStatus, first); ok {
			t.Fatalf("refused request %d was admitted", i)
		}
	}
	// Had the refusals been recorded, the thread bucket would hold 130
	// entries and refuse every later run of this thread.
	second := runKey(testApp, testDeployment, testTenant, testThread, "run-2")
	if ok, _ := limiter.Allow(ratelimit.ScopeStatus, second); !ok {
		t.Fatal("a new run of the same thread was refused; want refusals not to be recorded")
	}
}

func TestRetryAfterSeconds(t *testing.T) {
	t.Parallel()

	now, advance := newClock(testStart)
	limiter := ratelimit.New(ratelimit.Defaults, now)
	key := runKey(testApp, testDeployment, testTenant, testThread, "run-1")

	for i := 0; i < 30; i++ {
		if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); !ok {
			t.Fatalf("call %d refused; want admitted", i+1)
		}
	}

	advance(10 * time.Second)
	ok, retry := limiter.Allow(ratelimit.ScopeStatus, key)
	if ok {
		t.Fatal("refusal after the window opened became an admission")
	}
	if retry != 50*time.Second {
		t.Fatalf("retry after = %s; want 50s (the oldest entry leaves the window then)", retry)
	}

	advance(50*time.Second - 100*time.Millisecond)
	ok, retry = limiter.Allow(ratelimit.ScopeStatus, key)
	if ok {
		t.Fatal("refusal near the window edge became an admission")
	}
	if retry != time.Second {
		t.Fatalf("retry after = %s; want 1s (rounded up from 100ms, never below 1s)", retry)
	}
}

func TestKeysIncludeApp(t *testing.T) {
	t.Parallel()

	now, _ := newClock(testStart)
	limiter := ratelimit.New(ratelimit.Defaults, now)

	for _, app := range []string{testApp, "appb"} {
		key := runKey(app, testDeployment, testTenant, testThread, "run-1")
		for i := 1; i <= 30; i++ {
			if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); !ok {
				t.Fatalf("%s call %d refused; want each app's buckets to be its own", app, i)
			}
		}
		if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); ok {
			t.Fatalf("%s: the 31st call was admitted; want the per-run bucket to refuse it", app)
		}
	}
}

func TestAllowRefusesInvalidKey(t *testing.T) {
	t.Parallel()

	now, _ := newClock(testStart)
	limiter := ratelimit.New(ratelimit.Defaults, now)
	valid := runKey(testApp, testDeployment, testTenant, testThread, "run-1")

	bad := []ratelimit.Key{
		{}, // no field may be empty
		{App: "", Deployment: testDeployment, Tenant: testTenant, Thread: testThread, MJTI: "run-1"},
		{App: testApp, Deployment: "", Tenant: testTenant, Thread: testThread, MJTI: "run-1"},
		{App: testApp, Deployment: testDeployment, Tenant: "", Thread: testThread, MJTI: "run-1"},
		{App: testApp, Deployment: testDeployment, Tenant: testTenant, Thread: "", MJTI: "run-1"},
		{App: testApp, Deployment: testDeployment, Tenant: testTenant, Thread: testThread, MJTI: ""},
		{App: testApp, Deployment: testDeployment, Tenant: testTenant, Thread: testThread, MJTI: invalidIDCharID},
	}
	tooLong := runKey(testApp, testDeployment, strings.Repeat("t", 129), testThread, "run-1")
	bad = append(bad, tooLong)

	for _, key := range bad {
		if ok, _ := limiter.Allow(ratelimit.ScopeStatus, key); ok {
			t.Fatalf("key %+v was admitted; want an invalid caller key refused", key)
		}
	}
	// Invalid keys created no buckets and were not recorded.
	if ok, _ := limiter.Allow(ratelimit.ScopeStatus, valid); !ok {
		t.Fatal("a valid key was refused; want invalid keys to leave the buckets untouched")
	}
}
