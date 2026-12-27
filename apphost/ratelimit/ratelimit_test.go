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

// TestBucketsNeverShareAcrossApps proves the package invariant that every
// bucket key includes the app, bucket by bucket: two apps whose deployment,
// tenant, thread and mjti ids are identical never share a bucket, so
// exhausting one app's run, thread, tenant or runtime bucket leaves the
// other app's identical caller fully admitted.
func TestBucketsNeverShareAcrossApps(t *testing.T) {
	t.Parallel()

	const big = 1 << 20
	sharedIDs := runKey(testApp, testDeployment, testTenant, testThread, "run-1")

	buckets := []struct {
		name   string
		limits ratelimit.Limits
		// exhaust fills app A's bucket of this kind and returns the key
		// the app B caller will reuse.
		exhaust func(l *ratelimit.Limiter, key ratelimit.Key) ratelimit.Key
	}{
		{
			name:   "run",
			limits: ratelimit.Limits{PerRun: 1, PerThread: big, PerTenant: big, PerRuntime: big},
			exhaust: func(l *ratelimit.Limiter, key ratelimit.Key) ratelimit.Key {
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
					t.Fatal("the first call was refused")
				}
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("app A's run bucket did not fill")
				}
				return key
			},
		},
		{
			name:   "thread",
			limits: ratelimit.Limits{PerRun: big, PerThread: 2, PerTenant: big, PerRuntime: big},
			exhaust: func(l *ratelimit.Limiter, key ratelimit.Key) ratelimit.Key {
				for _, mjti := range []string{"run-1", "run-2"} {
					key.MJTI = mjti
					if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
						t.Fatalf("the %s call was refused", mjti)
					}
				}
				key.MJTI = "run-3"
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("app A's thread bucket did not fill")
				}
				return key
			},
		},
		{
			name:   "tenant",
			limits: ratelimit.Limits{PerRun: big, PerThread: big, PerTenant: 2, PerRuntime: big},
			exhaust: func(l *ratelimit.Limiter, key ratelimit.Key) ratelimit.Key {
				for _, thread := range []string{testThread, testThread[:len(testThread)-1] + "4"} {
					key.Thread = thread
					if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
						t.Fatalf("the %s call was refused", thread)
					}
				}
				key.Thread = testThread[:len(testThread)-1] + "5"
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("app A's tenant bucket did not fill")
				}
				return key
			},
		},
		{
			name:   "runtime deployment",
			limits: ratelimit.Limits{PerRun: big, PerThread: big, PerTenant: big, PerRuntime: 2},
			exhaust: func(l *ratelimit.Limiter, key ratelimit.Key) ratelimit.Key {
				for _, tenant := range []string{testTenant, testTenant[:len(testTenant)-1] + "4"} {
					key.Tenant = tenant
					key.Thread = tenant // keep every lower bucket far from its limit
					if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
						t.Fatalf("the %s call was refused", tenant)
					}
				}
				key.Tenant = testTenant[:len(testTenant)-1] + "5"
				key.Thread = key.Tenant
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("app A's runtime bucket did not fill")
				}
				return key
			},
		},
	}

	for _, bucket := range buckets {
		bucket := bucket
		t.Run(bucket.name, func(t *testing.T) {
			t.Parallel()
			now, _ := newClock(testStart)
			limiter := ratelimit.New(map[ratelimit.Scope]ratelimit.Limits{
				ratelimit.ScopeStatus: bucket.limits,
			}, now)

			key := bucket.exhaust(limiter, sharedIDs)
			other := key
			other.App = "appb"
			if ok, _ := limiter.Allow(ratelimit.ScopeStatus, other); !ok {
				t.Fatalf("app B was refused through app A's full %s bucket; want every bucket key to include the app", bucket.name)
			}
		})
	}
}

// TestBucketsSeparateScopes proves each scope counts its own requests
// (contract §3.5): the limits are per scope, so a caller that exhausted one
// scope's budget still has every other scope's budget untouched — bucket by
// bucket, so every bucket key is proven to carry the scope on its own. In
// each subtest the calls that fill the bucket vary every other key field,
// so only the bucket under test can refuse.
func TestBucketsSeparateScopes(t *testing.T) {
	t.Parallel()

	const big = 1 << 20
	buckets := []struct {
		name   string
		limits ratelimit.Limits
		// exhaust fills the status bucket of this kind and returns the
		// key the search and fetch calls will reuse.
		exhaust func(t *testing.T, l *ratelimit.Limiter) ratelimit.Key
	}{
		{
			name:   "run",
			limits: ratelimit.Limits{PerRun: 1, PerThread: big, PerTenant: big, PerRuntime: big},
			exhaust: func(t *testing.T, l *ratelimit.Limiter) ratelimit.Key {
				key := runKey(testApp, testDeployment, testTenant, testThread, "run-1")
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
					t.Fatal("the first status call was refused")
				}
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("the second status call was admitted; want the status run bucket full")
				}
				return key
			},
		},
		{
			name:   "thread",
			limits: ratelimit.Limits{PerRun: big, PerThread: 2, PerTenant: big, PerRuntime: big},
			exhaust: func(t *testing.T, l *ratelimit.Limiter) ratelimit.Key {
				for _, mjti := range []string{"run-1", "run-2"} {
					key := runKey(testApp, testDeployment, testTenant, testThread, mjti)
					if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
						t.Fatalf("the %s status call was refused", mjti)
					}
				}
				key := runKey(testApp, testDeployment, testTenant, testThread, "run-3")
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("the third status call was admitted; want the status thread bucket full")
				}
				return key
			},
		},
		{
			name:   "tenant",
			limits: ratelimit.Limits{PerRun: big, PerThread: big, PerTenant: 2, PerRuntime: big},
			exhaust: func(t *testing.T, l *ratelimit.Limiter) ratelimit.Key {
				for _, thread := range []string{testThread, testThread[:len(testThread)-1] + "4"} {
					key := runKey(testApp, testDeployment, testTenant, thread, "run-1")
					if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
						t.Fatalf("the %s status call was refused", thread)
					}
				}
				key := runKey(testApp, testDeployment, testTenant, testThread[:len(testThread)-1]+"5", "run-1")
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("the third status call was admitted; want the status tenant bucket full")
				}
				return key
			},
		},
		{
			name:   "runtime deployment",
			limits: ratelimit.Limits{PerRun: big, PerThread: big, PerTenant: big, PerRuntime: 2},
			exhaust: func(t *testing.T, l *ratelimit.Limiter) ratelimit.Key {
				for _, tenant := range []string{testTenant, testTenant[:len(testTenant)-1] + "4"} {
					key := runKey(testApp, testDeployment, tenant, tenant, "run-1")
					if ok, _ := l.Allow(ratelimit.ScopeStatus, key); !ok {
						t.Fatalf("the %s status call was refused", tenant)
					}
				}
				third := testTenant[:len(testTenant)-1] + "5"
				key := runKey(testApp, testDeployment, third, third, "run-1")
				if ok, _ := l.Allow(ratelimit.ScopeStatus, key); ok {
					t.Fatal("the third status call was admitted; want the status runtime bucket full")
				}
				return key
			},
		},
	}

	for _, bucket := range buckets {
		bucket := bucket
		t.Run(bucket.name, func(t *testing.T) {
			t.Parallel()
			now, _ := newClock(testStart)
			limiter := ratelimit.New(map[ratelimit.Scope]ratelimit.Limits{
				ratelimit.ScopeStatus: bucket.limits,
				ratelimit.ScopeSearch: bucket.limits,
				ratelimit.ScopeFetch:  bucket.limits,
			}, now)

			key := bucket.exhaust(t, limiter)
			if ok, _ := limiter.Allow(ratelimit.ScopeSearch, key); !ok {
				t.Fatalf("the search call was refused through the spent status %s bucket; want each scope's buckets separate", bucket.name)
			}
			if ok, _ := limiter.Allow(ratelimit.ScopeFetch, key); !ok {
				t.Fatalf("the fetch call was refused through the spent status %s bucket; want each scope's buckets separate", bucket.name)
			}
		})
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
