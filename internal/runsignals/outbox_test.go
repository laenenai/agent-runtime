package runsignals_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	"go.opentelemetry.io/otel"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/opsgauges"
	"github.com/laenenai/agent-runtime/internal/restatex"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/runsignals"
	"github.com/laenenai/agent-runtime/internal/telemetry"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// contractApp answers as the contract's receiver does (§17): a known signal_id is
// DUPLICATE (checked before seq), a seq not greater than the last applied is
// STALE, anything else ACCEPTED. fail lists the request numbers that fail
// before the app applies anything.
type contractApp struct {
	mu      sync.Mutex
	seen    map[string]bool
	last    uint64
	stales  int
	fail    func(n int) bool
	applied []string
}

func newContractApp(fail func(n int) bool) *contractApp {
	return &contractApp{seen: map[string]bool{}, fail: fail}
}

func (k *contractApp) answer(n int, req *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
	k.mu.Lock()
	defer k.mu.Unlock()
	if k.fail != nil && k.fail(n) {
		return 0, true, false
	}
	if k.seen[req.GetSignalId()] {
		return agentsv1.ReportRunSignalResponse_RESULT_DUPLICATE, false, false
	}
	if req.GetSeq() <= k.last {
		k.stales++
		return agentsv1.ReportRunSignalResponse_RESULT_STALE, false, false
	}
	k.seen[req.GetSignalId()] = true
	k.last = req.GetSeq()
	k.applied = append(k.applied, req.GetSignalId())
	return agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED, false, false
}

// metricsReader installs the telemetry package's test metric reader for the
// test's lifetime and returns its collector.
func metricsReader(t *testing.T) func() []telemetry.TestMetricPoint {
	t.Helper()
	collect, restore := telemetry.InstallTestMetricReader()
	t.Cleanup(restore)
	return collect
}

// signalCounts sums agentruntime.app.signals by outcome.
func signalCounts(t *testing.T, collect func() []telemetry.TestMetricPoint) map[string]int64 {
	t.Helper()
	out := map[string]int64{}
	for _, p := range collect() {
		if p.Name == "agentruntime.app.signals" {
			out[p.Labels["outcome"]] += p.Value
		}
	}
	return out
}

// metricAttrValues returns every label value on every collected metric.
func metricAttrValues(t *testing.T, collect func() []telemetry.TestMetricPoint) []string {
	t.Helper()
	var out []string
	for _, p := range collect() {
		for _, v := range p.Labels {
			out = append(out, v)
		}
	}
	return out
}

// signalAudits reads the tenant's signal audit records for run.
func (h *harness) signalAudits(t *testing.T, run string) []audit.SignalRecord {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cons, err := h.js.OrderedConsumer(ctx, natsx.StreamAuditEvents, jetstream.OrderedConsumerConfig{
		FilterSubjects: []string{audit.SignalSubject(h.tk)},
	})
	if err != nil {
		t.Fatalf("audit consumer: %v", err)
	}
	var out []audit.SignalRecord
	for {
		batch, err := cons.FetchNoWait(100)
		if err != nil {
			t.Fatalf("fetch audit: %v", err)
		}
		n := 0
		for msg := range batch.Messages() {
			n++
			var rec audit.SignalRecord
			if json.Unmarshal(msg.Data(), &rec) == nil && rec.Run == run {
				out = append(out, rec)
			}
		}
		if n == 0 {
			return out
		}
	}
}

// TestRunSignalOutbox runs the outbox and delivery cases against one Restate
// endpoint; each subtest uses its own run. The subtests are named after the
// plan's tests.
func TestRunSignalOutbox(t *testing.T) {
	reader := metricsReader(t)
	h := newHarness(t)

	reset := func(t *testing.T) {
		t.Helper()
		h.clock.set(0)
		h.issuers.set(testIssuer(h.appURL), nil)
	}

	t.Run("TestSignalDeliveredOnce", func(t *testing.T) {
		reset(t)
		run := "run-once"
		h.putRun(t, run)
		sig := h.request(t, run, "aw_1", "write_note", `{"title":"x"}`)
		h.waitRequests(t, run, 1)
		h.waitDrained(t, run)
		time.Sleep(500 * time.Millisecond)
		reqs := h.app.requests(run)
		if len(reqs) != 1 {
			t.Fatalf("app saw %d requests, want 1", len(reqs))
		}
		if reqs[0].Req.GetSignalId() != sig.ID || reqs[0].Req.GetSeq() != 1 {
			t.Fatalf("request = %s seq %d, want %s seq 1", reqs[0].Req.GetSignalId(), reqs[0].Req.GetSeq(), sig.ID)
		}
	})

	t.Run("TestIngressRefusesDeliveryHandlers", func(t *testing.T) {
		// R3 Task 16: Enqueue and the delivery path's own handlers are
		// ingress-private.
		// The ingress refuses each with a 4xx before the handler runs. R3
		// Task 16g: QueueState is private too; the ops scanner reads it only
		// through the signed RunSignalsGate/QueueState, as runtime-internal.
		reset(t)
		run := "run-private"
		h.putRun(t, run)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		key := h.objKey(t, run)
		sigID := runsignals.SignalID(run, "approval_requested/aw_1")
		refused := []struct {
			service, key, handler string
			in                    any
		}{
			{"RunSignals", key, "Enqueue", runsignals.EnqueueInput{Signals: []runsignals.Signal{}}},
			{"RunSignals", key, "Head", nil},
			{"RunSignals", key, "Ack", runsignals.AckInput{ChainID: "c", SignalID: sigID, Attempt: 1, Result: runsignals.ResultAccepted}},
			{"RunSignals", key, "Fail", runsignals.FailInput{ChainID: "c", SignalID: sigID, Attempt: 1}},
			{"RunSignals", key, "Drop", runsignals.DropInput{ChainID: "c", SignalID: sigID, Attempt: 1, Reason: runsignals.DropExpired}},
			{runsignals.DeliveryServiceName, "", "Attempt", runsignals.AttemptInput{TK: h.tk, Run: run, ChainID: "c"}},
			{"RunSignals", key, "QueueState", nil},
		}
		for _, r := range refused {
			err := h.ing.Call(ctx, r.service, r.key, r.handler, r.in, nil)
			var httpErr *restatex.HTTPError
			if !errors.As(err, &httpErr) || httpErr.Status < 400 || httpErr.Status > 499 {
				t.Fatalf("%s/%s through the ingress = %v, want a 4xx refusal", r.service, r.handler, err)
			}
		}
		var qs runsignals.QueueState
		unsigned := h.ing
		unsigned.Caller = nil
		for name, c := range map[string]*restatex.Ingress{"unsigned": &unsigned, "apigw": &h.ing} {
			err := runsignals.CallQueueState(ctx, c, key, &qs)
			var httpErr *restatex.HTTPError
			if !errors.As(err, &httpErr) || httpErr.Status != http.StatusForbidden {
				t.Fatalf("%s RunSignalsGate/QueueState = %v, want the opaque 403", name, err)
			}
		}
		if err := runsignals.CallQueueState(ctx, h.runtimeIngress(), key, &qs); err != nil {
			t.Fatalf("runtime-internal RunSignalsGate/QueueState: %v", err)
		}
	})

	t.Run("TestAttemptSurvivesHeadOutage", func(t *testing.T) {
		// R3 Task 16 (I1): a callee another handler waits on must not be
		// killed by a short outage, or the caller fails for good. Head fails
		// for 45 s (a runtime restart); kill-read would kill it at its 10th
		// attempt (about 26 s, 35 s with Restate's jitter) and stall the
		// chain. Under its pause policy the waiting Attempt still delivers the
		// signal once Head answers again (its retry near 64 s).
		const headOutage = 45 * time.Second
		reset(t)
		run := "run-head-outage"
		h.putRun(t, run)
		key := h.objKey(t, run)
		var mu sync.Mutex
		var start time.Time
		restore := runsignals.SetHeadFailForTest(func(k string) error {
			if k != key {
				return nil
			}
			mu.Lock()
			defer mu.Unlock()
			if start.IsZero() {
				start = time.Now()
			}
			if time.Since(start) < headOutage {
				return errors.New("test: head outage")
			}
			return nil
		})
		defer restore()
		h.request(t, run, "aw_1", "write_note", `{}`)
		waitFor(t, 2*time.Minute, "a delivery after the Head outage", func() bool { return len(h.app.requests(run)) >= 1 })
		mu.Lock()
		began := start
		mu.Unlock()
		if began.IsZero() || time.Since(began) < headOutage {
			t.Fatalf("the signal was delivered without the Head outage (outage start %v)", began)
		}
		h.waitDrained(t, run)
	})

	t.Run("TestSignalAppDownThenUp", func(t *testing.T) {
		reset(t)
		run := "run-down-up"
		h.putRun(t, run)
		// Down for three attempts; the fourth is applied but its answer is
		// lost; the fifth re-sends and gets DUPLICATE, which ends delivery.
		k := newContractApp(func(n int) bool { return n <= 3 })
		h.app.setAnswer(run, func(n int, req *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			r, fail, hang := k.answer(n, req)
			if n == 4 {
				return 0, true, false // applied, acknowledgement lost
			}
			return r, fail, hang
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitRequests(t, run, 5)
		h.waitDrained(t, run)
		time.Sleep(700 * time.Millisecond)
		reqs := h.app.requests(run)
		if len(reqs) != 5 {
			t.Fatalf("app saw %d requests, want 5", len(reqs))
		}
		if len(k.applied) != 1 {
			t.Fatalf("app applied %d signals, want exactly 1", len(k.applied))
		}
	})

	t.Run("TestSignalStaleEndsDelivery", func(t *testing.T) {
		reset(t)
		run := "run-stale-ends"
		h.putRun(t, run)
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			return agentsv1.ReportRunSignalResponse_RESULT_STALE, false, false
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitRequests(t, run, 1)
		h.waitDrained(t, run)
		time.Sleep(500 * time.Millisecond)
		if n := len(h.app.requests(run)); n != 1 {
			t.Fatalf("app saw %d requests after STALE, want 1", n)
		}
	})

	t.Run("TestSignalStaleAudited", func(t *testing.T) {
		reset(t)
		run := "run-stale-audit"
		h.putRun(t, run)
		before := signalCounts(t, reader)["stale"]
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			return agentsv1.ReportRunSignalResponse_RESULT_STALE, false, false
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitDrained(t, run)
		if got := signalCounts(t, reader)["stale"] - before; got != 1 {
			t.Fatalf("stale count grew by %d, want 1", got)
		}
		var recs []audit.SignalRecord
		waitFor(t, 10*time.Second, "a stale audit record", func() bool {
			recs = h.signalAudits(t, run)
			return len(recs) > 0
		})
		if len(recs) != 1 || recs[0].Outcome != audit.SignalStale || recs[0].Count != 1 {
			t.Fatalf("audit records = %+v, want one stale record", recs)
		}
	})

	t.Run("TestSignalOrderPerRun", func(t *testing.T) {
		reset(t)
		run := "run-order"
		h.putRun(t, run)
		k := newContractApp(func(n int) bool { return n <= 2 })
		h.app.setAnswer(run, k.answer)
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateDecided, "approve:jti-1")
		stopped, err := runsignals.RunStopped(run, runsignals.ReasonLimitSteps)
		if err != nil {
			t.Fatalf("RunStopped: %v", err)
		}
		h.enqueue(t, run, stopped)
		h.waitDrained(t, run)
		got := kindsOf(distinct(h.app.requests(run)))
		want := []string{"approval_requested", "approval_resolved/APPROVAL_OUTCOME_DECIDED", "run_stopped"}
		if fmt.Sprint(got) != fmt.Sprint(want) {
			t.Fatalf("arrival order = %v, want %v", got, want)
		}
		var last uint64
		for _, r := range distinct(h.app.requests(run)) {
			if r.Req.GetSeq() <= last {
				t.Fatalf("seq %d after %d: not increasing", r.Req.GetSeq(), last)
			}
			last = r.Req.GetSeq()
		}
		if k.stales != 0 {
			t.Fatalf("%d STALE answers, want none", k.stales)
		}
	})

	t.Run("TestSignalExpiredDroppedWithAudit", func(t *testing.T) {
		reset(t)
		run := "run-expired"
		h.putRun(t, run)
		before := signalCounts(t, reader)["expired"]
		var once sync.Once
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			// The app is down; after the first failure the clock passes
			// max life + 24 h.
			once.Do(func() { h.clock.set(time.Hour + 24*time.Hour + time.Minute) })
			return 0, true, false
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateExpired, "run:"+run)
		h.waitDrained(t, run)
		if got := signalCounts(t, reader)["expired"] - before; got != 2 {
			t.Fatalf("expired count grew by %d, want 2 (the head and the signal behind it)", got)
		}
		var recs []audit.SignalRecord
		waitFor(t, 10*time.Second, "an expiry audit record", func() bool {
			recs = h.signalAudits(t, run)
			return len(recs) > 0
		})
		if len(recs) != 1 || recs[0].Outcome != audit.SignalExpired || recs[0].Count != 2 {
			t.Fatalf("audit records = %+v, want one expired record covering 2 signals", recs)
		}
	})

	t.Run("TestSignalCallTokenFreshPerAttempt", func(t *testing.T) {
		reset(t)
		run := "run-token"
		h.putRun(t, run)
		h.app.setAnswer(run, newContractApp(func(n int) bool { return n <= 2 }).answer)
		sig := h.request(t, run, "aw_1", "write_note", `{}`)
		reqs := h.waitRequests(t, run, 3)
		jtis := map[string]bool{}
		for _, r := range reqs {
			c := r.Claims
			if c == nil {
				t.Fatal("a request carried no readable token")
			}
			jti, _ := c["jti"].(string)
			if jti == "" || jtis[jti] {
				t.Fatalf("token jti %q repeated or empty", jti)
			}
			jtis[jti] = true
			act, _ := c["act"].(map[string]any)
			if c["scope"] != "run.signal" || c["aud"] != testAudience || act["kind"] != "runtime" ||
				c["sig"] != sig.ID || c["sseq"] != float64(r.Req.GetSeq()) || c["mjti"] != "mjti-"+run ||
				c["app"] != appKeyOf(testIss) || c["iss"] != testDeployment {
				t.Fatalf("token claims = %v", c)
			}
		}
	})

	t.Run("TestSignalCarriesMJTIAndSeq", func(t *testing.T) {
		reset(t)
		run := "run-mjti"
		h.putRun(t, run)
		sig := h.request(t, run, "aw_1", "write_note", `{}`)
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateCancelled, "cancel:x")
		h.waitDrained(t, run)
		// A replay of the step re-enqueues the same signal: same id, ignored.
		again, err := runsignals.ApprovalRequested(run, runsignals.ApprovalRequestedInput{
			ApprovalID: "aw_1", Tool: "write_note", ArgumentsJSON: `{}`, ActionHash: mustActionHash(t, "write_note", `{}`),
		})
		if err != nil {
			t.Fatalf("ApprovalRequested: %v", err)
		}
		if again.ID != sig.ID {
			t.Fatalf("signal id changed across a replay: %s vs %s", again.ID, sig.ID)
		}
		h.enqueue(t, run, again)
		time.Sleep(500 * time.Millisecond)
		reqs := h.app.requests(run)
		if len(reqs) != 2 {
			t.Fatalf("app saw %d requests, want 2", len(reqs))
		}
		for i, r := range reqs {
			if r.Req.GetMjti() != "mjti-"+run || r.Req.GetMjti() != r.Claims["mjti"] {
				t.Fatalf("request %d mjti = %q, token mjti %v", i, r.Req.GetMjti(), r.Claims["mjti"])
			}
			if r.Req.GetSeq() != uint64(i+1) || r.Req.GetRunId() != run {
				t.Fatalf("request %d seq/run = %d/%s", i, r.Req.GetSeq(), r.Req.GetRunId())
			}
		}
	})

	t.Run("TestSignalIDDeterministic", func(t *testing.T) {
		reset(t)
		run := "run-sigid"
		h.putRun(t, run)
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			return 0, false, true // hang: the head stays in flight
		})
		stopped, _ := runsignals.RunStopped(run, runsignals.ReasonPolicy)
		h.enqueue(t, run, stopped)
		first := h.head(t, run)
		h.enqueue(t, run, stopped)
		second := h.head(t, run)
		if !first.Present || first.Signal.ID != runsignals.SignalID(run, "run_stopped") {
			t.Fatalf("head = %+v", first)
		}
		if second.Signal.Seq != first.Signal.Seq || second.Signal.ID != first.Signal.ID {
			t.Fatalf("re-enqueue changed the head: %+v -> %+v", first.Signal, second.Signal)
		}
		h.app.setAnswer(run, nil)
		h.waitDrained(t, run)
	})

	t.Run("TestSignalHeldResolvedDeliveredLate", func(t *testing.T) {
		reset(t)
		run := "run-held-late"
		h.putRun(t, run)
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitDrained(t, run)
		heldUntil := time.Now().Add(7 * 24 * time.Hour).Unix()
		if _, err := h.records.SetHeld(context.Background(), h.tk, run, heldUntil); err != nil {
			t.Fatalf("SetHeld: %v", err)
		}
		up := make(chan struct{})
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			select {
			case <-up:
				return agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED, false, false
			default:
				return 0, true, false
			}
		})
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateHeld, "run:"+run)
		h.waitRequests(t, run, 2)
		// Six days after landing, the app comes back.
		h.clock.set(6 * 24 * time.Hour)
		close(up)
		h.waitDrained(t, run)
		last := h.app.requests(run)[len(h.app.requests(run))-1]
		if last.Req.GetApprovalResolved().GetOutcome() != agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_HELD {
			t.Fatalf("last request = %v, want approval_resolved{held} delivered", last.Req)
		}
	})

	t.Run("TestHeldTransitionsEmitResolved", func(t *testing.T) {
		for _, row := range []struct {
			name, to, author string
			want             agentsv1.ApprovalOutcome
		}{
			{"cancelled", approvalstate.StateCancelled, "cancel:tk.at.mjti:1", agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_CANCELLED},
			{"decided", approvalstate.StateDecided, "continuation:run-cont", agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_DECIDED},
			{"expired", approvalstate.StateExpired, "sweeper:123", agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_EXPIRED},
		} {
			t.Run(row.name, func(t *testing.T) {
				reset(t)
				run := "run-held-" + row.name
				h.putRun(t, run)
				h.request(t, run, "aw_1", "write_note", `{}`)
				h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateHeld, "run:"+run)
				res := h.resolve(t, run, "aw_1", approvalstate.StateHeld, row.to, row.author)
				if !res.Won {
					t.Fatalf("held -> %s lost: %+v", row.to, res)
				}
				// A retry of the same transition enqueues nothing new.
				h.resolve(t, run, "aw_1", approvalstate.StateHeld, row.to, row.author)
				h.waitDrained(t, run)
				reqs := distinct(h.app.requests(run))
				var outs []*agentsv1.ReportRunSignalRequest
				for _, r := range reqs {
					if r.Req.GetApprovalResolved().GetOutcome() == row.want {
						outs = append(outs, r.Req)
					}
				}
				if len(outs) != 1 || len(reqs) != 3 {
					t.Fatalf("requests = %v, want requested, held and exactly one %v", kindsOf(reqs), row.want)
				}
				if outs[0].GetSeq() != 3 {
					t.Fatalf("seq = %d, want 3 (the next per-run seq)", outs[0].GetSeq())
				}
			})
		}
	})

	t.Run("TestSignalOneInFlight", func(t *testing.T) {
		reset(t)
		run := "run-one-flight"
		h.putRun(t, run)
		k := newContractApp(nil)
		// The first attempt hangs past the 3 s timeout; later ones answer.
		h.app.setAnswer(run, func(n int, req *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			if n == 1 {
				return 0, false, true
			}
			return k.answer(n, req)
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitRequests(t, run, 1)
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateDecided, "approve:jti-1")
		stopped, _ := runsignals.RunStopped(run, runsignals.ReasonLimitTime)
		h.enqueue(t, run, stopped)
		h.waitDrained(t, run)
		if c := h.app.maxConcurrent(run); c != 1 {
			t.Fatalf("max concurrent requests = %d, want 1", c)
		}
		reqs := h.app.requests(run)
		if reqs[1].Req.GetSignalId() != reqs[0].Req.GetSignalId() {
			t.Fatal("a second signal was sent while the first was unacknowledged")
		}
		if k.stales != 0 {
			t.Fatalf("a retried earlier signal got STALE %d times", k.stales)
		}
	})

	t.Run("TestSignalActionHashOverSentTool", func(t *testing.T) {
		reset(t)
		run := "run-hash"
		h.putRun(t, run)
		args := `{"b":[1,2,{"z":true,"a":null}],"a":"é"}`
		canonical := `{"a":"é","b":[1,2,{"a":null,"z":true}]}`
		h.request(t, run, "aw_1", "write_note", canonical)
		reqs := h.waitRequests(t, run, 1)
		body := reqs[0].Req.GetApprovalRequested()
		got, err := appauth.ActionHash(body.GetTool(), json.RawMessage(body.GetArgumentsJson()))
		if err != nil {
			t.Fatalf("recompute: %v", err)
		}
		if got != body.GetActionHash() {
			t.Fatalf("recomputed %s, signal carries %s", got, body.GetActionHash())
		}
		if want := mustActionHash(t, "write_note", args); want != got {
			t.Fatalf("hash over the sent tool and arguments %s differs from the request's %s", got, want)
		}
	})

	t.Run("TestSignalSealedAtRest", func(t *testing.T) {
		reset(t)
		run := "run-sealed"
		h.putRun(t, run)
		const canary = "CANARY-sealed-7f3a"
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			return 0, true, false
		})
		h.request(t, run, "aw_1", "write_note", `{"note":"`+canary+`"}`)
		h.waitRequests(t, run, 1)
		rows := testenv.RestateQuery(t, h.ing, fmt.Sprintf(
			"SELECT key, value_utf8, value FROM state WHERE service_name = 'RunSignals' AND service_key = '%s'", h.objKey(t, run)))
		if len(rows) == 0 {
			t.Fatal("the outbox has no state")
		}
		for _, row := range rows {
			raw, _ := json.Marshal(row)
			for _, needle := range []string{canary, base64.StdEncoding.EncodeToString([]byte(canary))} {
				if bytes.Contains(raw, []byte(needle)) {
					t.Fatalf("outbox state holds the plaintext argument: %s", raw)
				}
			}
		}
		// The body still reached the app intact.
		if got := h.app.requests(run)[0].Req.GetApprovalRequested().GetArgumentsJson(); !strings.Contains(got, canary) {
			t.Fatalf("sent arguments = %q, want the canary", got)
		}
		h.app.setAnswer(run, nil)
		h.waitDrained(t, run)
	})

	t.Run("TestSignalArgumentsCanary", func(t *testing.T) {
		reset(t)
		run := "run-canary"
		h.putRun(t, run)
		const canary = "CANARY-args-91be"
		var logs bytes.Buffer
		var logMu sync.Mutex
		prevLog := slog.Default()
		slog.SetDefault(slog.New(slog.NewTextHandler(&lockedWriter{w: &logs, mu: &logMu}, &slog.HandlerOptions{Level: slog.LevelDebug})))
		t.Cleanup(func() { slog.SetDefault(prevLog) })
		spans := tracetest.NewSpanRecorder()
		tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(spans))
		prevTP := otel.GetTracerProvider()
		otel.SetTracerProvider(tp)
		t.Cleanup(func() { otel.SetTracerProvider(prevTP); _ = tp.Shutdown(context.Background()) })

		var once sync.Once
		h.app.setAnswer(run, func(n int, _ *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			if n >= 3 {
				once.Do(func() { h.clock.set(26 * time.Hour) })
			}
			return 0, true, false
		})
		h.request(t, run, "aw_1", "write_note", `{"secret":"`+canary+`"}`)
		h.waitRequests(t, run, 3)
		h.waitDrained(t, run)
		logMu.Lock()
		logged := logs.String()
		logMu.Unlock()
		if strings.Contains(logged, canary) {
			t.Fatal("the argument canary appeared in a log line")
		}
		for _, v := range metricAttrValues(t, reader) {
			if strings.Contains(v, canary) || strings.Contains(v, run) {
				t.Fatalf("metric label %q carries the canary or a run id", v)
			}
		}
		for _, s := range spans.Ended() {
			for _, a := range s.Attributes() {
				if strings.Contains(a.Value.String(), canary) {
					t.Fatalf("span %s attribute %s carries the canary", s.Name(), a.Key)
				}
			}
		}
		for _, rec := range h.signalAudits(t, run) {
			raw, _ := json.Marshal(rec)
			if bytes.Contains(raw, []byte(canary)) {
				t.Fatal("the drop audit record carries the canary")
			}
		}
	})

	t.Run("TestTransitionNotBlockedByDelivery", func(t *testing.T) {
		for _, mode := range []string{"refusing", "hanging"} {
			t.Run(mode, func(t *testing.T) {
				reset(t)
				down := make(chan struct{})
				answer := func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
					select {
					case <-down:
						return agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED, false, false
					default:
					}
					if mode == "hanging" {
						return 0, false, true
					}
					return 0, true, false
				}
				timed := func(what string, f func()) {
					start := time.Now()
					f()
					if d := time.Since(start); d > 10*time.Second {
						t.Fatalf("%s took %v with the app %s, want under 10 s", what, d, mode)
					}
				}
				approveRun, heldRun, contRun := "run-nb-a-"+mode, "run-nb-h-"+mode, "run-nb-c-"+mode
				for _, run := range []string{approveRun, heldRun, contRun} {
					h.putRun(t, run)
					h.app.setAnswer(run, answer)
					h.request(t, run, "aw_1", "write_note", `{}`)
				}
				h.waitRequests(t, approveRun, 1)
				timed("Approve's transition", func() {
					h.resolve(t, approveRun, "aw_1", approvalstate.StatePending, approvalstate.StateDecided, "approve:jti-nb")
				})
				h.resolve(t, heldRun, "aw_1", approvalstate.StatePending, approvalstate.StateHeld, "run:"+heldRun)
				stopped, _ := runsignals.RunStopped(heldRun, runsignals.ReasonStoppedByApp)
				timed("a held-run cancel", func() {
					h.resolve(t, heldRun, "aw_1", approvalstate.StateHeld, approvalstate.StateCancelled, "cancel:nb", stopped)
				})
				h.resolve(t, contRun, "aw_1", approvalstate.StatePending, approvalstate.StateHeld, "run:"+contRun)
				timed("a continuation", func() {
					h.resolve(t, contRun, "aw_1", approvalstate.StateHeld, approvalstate.StateDecided, "continuation:run-next")
				})
				close(down)
				for _, run := range []string{approveRun, heldRun, contRun} {
					h.waitDrained(t, run)
					var last uint64
					for _, r := range distinct(h.app.requests(run)) {
						if r.Req.GetSeq() <= last {
							t.Fatalf("%s: seq %d after %d", run, r.Req.GetSeq(), last)
						}
						last = r.Req.GetSeq()
					}
				}
				if got := kindsOf(distinct(h.app.requests(heldRun))); fmt.Sprint(got) != fmt.Sprint([]string{
					"approval_requested", "approval_resolved/APPROVAL_OUTCOME_HELD",
					"approval_resolved/APPROVAL_OUTCOME_CANCELLED", "run_stopped",
				}) {
					t.Fatalf("held run's signals = %v", got)
				}
			})
		}
	})

	t.Run("TestOneDeliverChain", func(t *testing.T) {
		reset(t)
		run := "run-one-chain"
		h.putRun(t, run)
		k := newContractApp(nil)
		h.app.setAnswer(run, k.answer)

		// A first chain delivers one signal and ends; remember its id.
		h.app.setAnswer(run, func(n int, req *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			if n == 1 {
				return 0, true, false // keep the head in flight long enough to read its chain
			}
			return k.answer(n, req)
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitRequests(t, run, 1)
		oldChain := h.head(t, run).ChainID
		if oldChain == "" {
			t.Fatal("no chain in flight")
		}
		h.waitDrained(t, run)

		// Force the race: the Attempt that popped the last signal is held
		// open after its Ack while the test enqueues the next signal, which
		// must start exactly one new chain.
		popped := make(chan struct{}, 8)
		release := make(chan struct{})
		var holdOnce sync.Once
		restore := runsignals.SetAfterAckForTest(func(r string) {
			if r != run {
				return
			}
			popped <- struct{}{}
			holdOnce.Do(func() { <-release })
		})
		defer restore()
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateExpired, "run:"+run)
		select {
		case <-popped:
		case <-time.After(30 * time.Second):
			t.Fatal("the Ack never popped the last signal")
		}
		if h.head(t, run).Present {
			t.Fatal("the queue was not empty after the Ack popped its last signal")
		}
		h.request(t, run, "aw_2", "write_note", `{}`)
		newChain := h.head(t, run).ChainID
		close(release)
		h.waitDrained(t, run)
		if newChain == "" || newChain == oldChain {
			t.Fatalf("new chain %q, old chain %q: want a fresh chain", newChain, oldChain)
		}
		if c := h.app.maxConcurrent(run); c != 1 {
			t.Fatalf("max concurrent = %d, want 1: two chains ran", c)
		}
		if k.stales != 0 || len(k.applied) != 3 {
			t.Fatalf("applied %d signals with %d STALE, want 3 and 0", len(k.applied), k.stales)
		}

		// The real earlier chain's Attempt and Fail are ignored. Both handlers
		// are ingress-private: the relay calls them from a Restate context.
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		seen := len(h.app.requests(run))
		if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayService, runsignals.DeliveryServiceName, "", "Attempt",
			runsignals.AttemptInput{TK: h.tk, Run: run, ChainID: oldChain}, nil); err != nil {
			t.Fatalf("stale Attempt: %v", err)
		}
		if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayObject, "RunSignals", h.objKey(t, run), "Fail",
			runsignals.FailInput{ChainID: oldChain, SignalID: runsignals.SignalID(run, "approval_requested/aw_1"), Attempt: 1}, nil); err != nil {
			t.Fatalf("stale Fail: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
		if len(h.app.requests(run)) != seen || h.head(t, run).Present {
			t.Fatal("a stale chain's message started delivery")
		}
	})

	t.Run("TestStaleAckIgnored", func(t *testing.T) {
		reset(t)
		run := "run-stale-ack"
		h.putRun(t, run)
		// Attempt 1 fails; attempt 2 hangs, so the head sits at attempt 2.
		h.app.setAnswer(run, func(n int, _ *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			if n == 1 {
				return 0, true, false
			}
			return 0, false, true
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateExpired, "run:"+run)
		h.waitRequests(t, run, 2)
		head := h.head(t, run)
		if head.Attempt < 2 {
			t.Fatalf("head attempt = %d, want at least 2", head.Attempt)
		}
		before := signalCounts(t, reader)["ignored_answer"]
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		late := []struct {
			handler string
			in      any
		}{
			// The real previous attempt's answers, arriving late (through the
			// relay: Ack and Fail are ingress-private).
			{"Ack", runsignals.AckInput{ChainID: head.ChainID, SignalID: head.Signal.ID, Attempt: head.Attempt - 1, Result: runsignals.ResultAccepted}},
			{"Fail", runsignals.FailInput{ChainID: head.ChainID, SignalID: head.Signal.ID, Attempt: head.Attempt - 1}},
			// The right attempt with another signal id.
			{"Ack", runsignals.AckInput{ChainID: head.ChainID, SignalID: runsignals.SignalID(run, "approval_resolved/aw_1/expired"), Attempt: head.Attempt, Result: runsignals.ResultAccepted}},
		}
		for _, l := range late {
			if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayObject, "RunSignals", h.objKey(t, run), l.handler, l.in, nil); err != nil {
				t.Fatalf("late %s: %v", l.handler, err)
			}
		}
		after := h.head(t, run)
		if after.ChainID != head.ChainID || after.Signal.ID != head.Signal.ID || after.Attempt != head.Attempt {
			t.Fatalf("head changed: %+v -> %+v", head, after)
		}
		if got := signalCounts(t, reader)["ignored_answer"] - before; got != 3 {
			t.Fatalf("ignored_answer grew by %d, want 3", got)
		}
		if c := h.app.maxConcurrent(run); c != 1 {
			t.Fatalf("max concurrent = %d, want 1: a late Fail started a second chain", c)
		}
		h.app.setAnswer(run, nil)
		h.waitDrained(t, run)
	})

	t.Run("TestCutoffReReadEachAttempt", func(t *testing.T) {
		reset(t)
		run := "run-cutoff"
		h.putRun(t, run) // max end in 1 h
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			return 0, true, false
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitRequests(t, run, 1)
		heldUntil := time.Now().Add(3 * 24 * time.Hour).Unix()
		if _, err := h.records.SetHeld(context.Background(), h.tk, run, heldUntil); err != nil {
			t.Fatalf("SetHeld: %v", err)
		}
		// Past max life + 24 h, but held: still attempted.
		h.clock.set(26 * time.Hour)
		n := len(h.app.requests(run))
		h.waitRequests(t, run, n+2)
		if !h.head(t, run).Present {
			t.Fatal("the signal was dropped at max life + 24 h although the run is held")
		}
		// Past held_until + 24 h: dropped.
		h.clock.set(3*24*time.Hour + 24*time.Hour + time.Minute)
		h.waitDrained(t, run)
	})

	t.Run("TestHeldTransitionCrashAfterCAS", func(t *testing.T) {
		for _, row := range []struct{ name, to, author string }{
			{"cancel", approvalstate.StateCancelled, "cancel:tk.at.mjti:7"},
			{"continuation", approvalstate.StateDecided, "continuation:run-next"},
			{"expiry", approvalstate.StateExpired, "sweeper:1700000000"},
		} {
			t.Run(row.name, func(t *testing.T) {
				reset(t)
				run := "run-crash-" + row.name
				h.putRun(t, run)
				h.request(t, run, "aw_1", "write_note", `{}`)
				h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateHeld, "run:"+run)
				key := h.approvalKey(t, run, "aw_1")
				// The CAS step writes the record, then "crashes" before its
				// result is journaled: Restate re-runs the step, which finds
				// the record in its target state by its own author.
				var crashed, mine atomic.Int32
				restoreCrash := runsignals.SetAfterTransitionKVWriteForTest(func(k string, won bool) error {
					if k == key && won && crashed.Add(1) == 1 {
						return errors.New("killed after the KV write")
					}
					return nil
				})
				defer restoreCrash()
				restoreMine := runsignals.SetOnAlreadyMineForTest(func(k string) {
					if k == key {
						mine.Add(1)
					}
				})
				defer restoreMine()
				res := h.resolve(t, run, "aw_1", approvalstate.StateHeld, row.to, row.author)
				if crashed.Load() != 1 {
					t.Fatalf("the CAS step crashed %d times after its KV write, want 1", crashed.Load())
				}
				if mine.Load() != 1 {
					t.Fatalf("the retried step took the already-mine branch %d times, want 1", mine.Load())
				}
				if !res.Won {
					t.Fatalf("the replay did not count as won: %+v", res)
				}
				h.waitDrained(t, run)
				count := 0
				for _, r := range h.app.requests(run) {
					if r.Req.GetApprovalResolved() != nil && r.Req.GetApprovalResolved().GetOutcome() != agentsv1.ApprovalOutcome_APPROVAL_OUTCOME_HELD {
						count++
					}
				}
				if count != 1 {
					t.Fatalf("the %s signal was delivered %d times, want exactly once", row.to, count)
				}
			})
		}
	})

	t.Run("TestApproveNotBlockedByAuditDown", func(t *testing.T) {
		reset(t)
		run := "run-audit-down"
		h.putRun(t, run)
		h.audit.down.Store(true)
		defer h.audit.down.Store(false)
		attempts := h.audit.attempts.Load()
		var answered atomic.Bool
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			if answered.CompareAndSwap(false, true) {
				return agentsv1.ReportRunSignalResponse_RESULT_STALE, false, false
			}
			return agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED, false, false
		})
		h.request(t, run, "aw_1", "write_note", `{}`)
		waitFor(t, 30*time.Second, "an audit publish attempt", func() bool { return h.audit.attempts.Load() > attempts })
		start := time.Now()
		res := h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateDecided, "approve:jti-audit")
		if d := time.Since(start); d > 10*time.Second || !res.Won {
			t.Fatalf("Approve's transition took %v (won %v) with the audit stream down, want under 10 s", d, res.Won)
		}
		h.waitDrained(t, run)
	})

	t.Run("TestSealFailureLeavesRecordUnchanged", func(t *testing.T) {
		reset(t)
		run := "run-seal-down"
		h.putRun(t, run)
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitDrained(t, run)
		h.keys.fail.Store(true)
		defer h.keys.fail.Store(false)
		resolved, _ := runsignals.ApprovalResolved(run, "aw_1", runsignals.OutcomeDecided)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		start := time.Now()
		var out runsignals.TransitionResult
		err := runsignals.CallTransition(ctx, &h.ing, h.objKey(t, run), runsignals.TransitionInput{
			ApprovalKey: h.approvalKey(t, run, "aw_1"), From: approvalstate.StatePending, To: approvalstate.StateDecided,
			Author: "approve:jti-seal", Decision: "approve", Approver: "idn_1",
			Signals: []runsignals.Signal{resolved},
		}, &out)
		if err == nil {
			t.Fatal("Transition succeeded although its signal could not be sealed")
		}
		if !strings.Contains(err.Error(), "503") {
			t.Fatalf("Transition error = %v, want Unavailable (503)", err)
		}
		if d := time.Since(start); d > 10*time.Second {
			t.Fatalf("the seal failure took %v, want within a caller's 10 s budget", d)
		}
		rec, gerr := h.approvals.Get(ctx, h.approvalKey(t, run, "aw_1"))
		if gerr != nil || rec.State != approvalstate.StatePending {
			t.Fatalf("approval record = %+v, %v; want pending, unchanged", rec, gerr)
		}
		if h.head(t, run).Present {
			t.Fatal("a signal was queued although sealing failed")
		}
	})

	t.Run("TestNoSignalsWithoutCapability", func(t *testing.T) {
		reset(t)
		run := "run-no-cap"
		h.putRun(t, run)
		b := h.binding(run)
		b.Signals = appauth.Endpoint{}
		sig, _ := runsignals.ApprovalRequested(run, runsignals.ApprovalRequestedInput{
			ApprovalID: "aw_1", Tool: "write_note", ArgumentsJSON: `{}`, ActionHash: mustActionHash(t, "write_note", `{}`),
		})
		res := h.transition(t, run, runsignals.TransitionInput{
			ApprovalKey: h.approvalKey(t, run, "aw_1"), From: runsignals.StateNone, To: approvalstate.StatePending,
			Author: "run:" + run, ActionHash: mustActionHash(t, "write_note", `{}`), Binding: b,
			Signals: []runsignals.Signal{sig},
		})
		if !res.Won {
			t.Fatalf("the approval record was not created: %+v", res)
		}
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateExpired, "run:"+run)
		time.Sleep(time.Second)
		if n := len(h.app.requests(run)); n != 0 || h.head(t, run).Present {
			t.Fatalf("app without signals got %d calls", n)
		}
	})

	t.Run("TestNoBacklogWriteWithoutSignals", func(t *testing.T) {
		// Kin review 4: an app without signals never queues anything, so its
		// approval transitions write nothing to the backlog index (not even a
		// delete marker) while holding the object's lock.
		reset(t)
		run := "run-no-cap-backlog"
		h.putRun(t, run)
		b := h.binding(run)
		b.Signals = appauth.Endpoint{}
		sig, _ := runsignals.ApprovalRequested(run, runsignals.ApprovalRequestedInput{
			ApprovalID: "aw_1", Tool: "write_note", ArgumentsJSON: `{}`, ActionHash: mustActionHash(t, "write_note", `{}`),
		})
		h.transition(t, run, runsignals.TransitionInput{
			ApprovalKey: h.approvalKey(t, run, "aw_1"), From: runsignals.StateNone, To: approvalstate.StatePending,
			Author: "run:" + run, ActionHash: mustActionHash(t, "write_note", `{}`), Binding: b,
			Signals: []runsignals.Signal{sig},
		})
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateExpired, "run:"+run)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		kv, err := h.js.KeyValue(ctx, runsignals.BucketBacklog)
		if err != nil {
			t.Fatalf("backlog bucket: %v", err)
		}
		hist, err := kv.History(ctx, h.tk.String()+"."+run)
		if !errors.Is(err, jetstream.ErrNoKeysFound) && !errors.Is(err, jetstream.ErrKeyNotFound) {
			t.Fatalf("backlog index for an app without signals has %d writes (%v), want none", len(hist), err)
		}
	})

	t.Run("TestQueueStateMetadataOnly", func(t *testing.T) {
		// Kin review round 3, minor 2: the scanner reads the queue through
		// QueueState, which answers whether a queue is present and its length,
		// and nothing else.
		reset(t)
		run := "run-queue-state"
		h.putRun(t, run)
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			return 0, true, false // down: the signal stays queued
		})
		h.request(t, run, "aw_1", "write_note", `{"title":"secret-title"}`)
		h.waitRequests(t, run, 1)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		var raw json.RawMessage
		if err := h.runtimeIngress().Call(ctx, runsignals.GateServiceName, "", "QueueState", runsignals.GateQueueInput{ObjectKey: h.objKey(t, run)}, &raw); err != nil {
			t.Fatalf("QueueState: %v", err)
		}
		var fields map[string]any
		if err := json.Unmarshal(raw, &fields); err != nil {
			t.Fatalf("QueueState answer %s: %v", raw, err)
		}
		for k := range fields {
			if k != "present" && k != "length" {
				t.Errorf("QueueState answer carries %q: %s", k, raw)
			}
		}
		for _, leak := range []string{"secret-title", run, "idn_1", testTenant, "thr_1", "mjti-", "sg_"} {
			if strings.Contains(string(raw), leak) {
				t.Errorf("QueueState answer carries %q: %s", leak, raw)
			}
		}
		present, err := runsignals.Heads{Ingress: h.runtimeIngress()}.QueuePresent(ctx, h.tk, run)
		if err != nil || !present || fields["length"] != float64(1) {
			t.Fatalf("QueuePresent = %v, %v; answer %s; want present, length 1", present, err, raw)
		}
		h.app.setAnswer(run, nil)
		h.waitDrained(t, run)
		if present, err := (runsignals.Heads{Ingress: h.runtimeIngress()}).QueuePresent(ctx, h.tk, run); err != nil || present {
			t.Fatalf("QueuePresent after the drain = %v, %v; want absent", present, err)
		}
	})

	t.Run("TestPhantomBacklogNeverStalled", func(t *testing.T) {
		// Kin review round 2, item 1: the final Note of the Ack that emptied
		// the queue was lost, so the index keeps a phantom entry. The scanner
		// asks RunSignals/Head before counting it stalled, finds no queue, and
		// removes it.
		reset(t)
		run := "run-phantom"
		h.putRun(t, run)
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitRequests(t, run, 1)
		h.waitDrained(t, run)
		const app = "app-example"
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		// The lost final write: the entry as it was before the Ack.
		if err := h.backlog.Note(ctx, h.tk, run, runsignals.BacklogNote{
			App: telemetry.AppNameFromRegistry(app), MaxEnd: time.Now().Add(time.Hour).Unix(),
			StallAfter: time.Second, Queue: []runsignals.Queued{{Kind: runsignals.KindApprovalRequested, Seq: 1}},
		}); err != nil {
			t.Fatalf("Note: %v", err)
		}
		scanner := &opsgauges.Scanner{
			Backlog: h.backlog,
			Heads:   runsignals.Heads{Ingress: h.runtimeIngress()},
			Apps:    backlogApps{name: app},
			Now:     func() time.Time { return time.Now().Add(10 * time.Minute) },
		}
		if err := scanner.Scan(ctx); err != nil {
			t.Fatalf("Scan: %v", err)
		}
		snap := scanner.Snapshot()
		appName := telemetry.AppNameFromRegistry(app)
		if snap.SignalStalled[appName] != 0 || snap.SignalBacklog[appName] != 0 {
			t.Fatalf("phantom entry counted: stalled %d, backlog %d; want 0 and 0", snap.SignalStalled[appName], snap.SignalBacklog[appName])
		}
		left, err := h.backlog.Scan(ctx)
		if err != nil {
			t.Fatalf("backlog Scan: %v", err)
		}
		for _, e := range left {
			if e.Run == run {
				t.Fatalf("phantom entry was not removed: %+v", e)
			}
		}
	})

	t.Run("TestSignalsSuspendedPauseThenResume", func(t *testing.T) {
		reset(t)
		run := "run-suspended"
		h.putRun(t, run)
		suspended := testIssuer(h.appURL)
		suspended.Capabilities[appauth.CapSignals] = appauth.Endpoint{URL: h.appURL, Audience: "changed-aud"}
		h.issuers.set(suspended, nil)
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.resolve(t, run, "aw_1", approvalstate.StatePending, approvalstate.StateExpired, "run:"+run)
		time.Sleep(1500 * time.Millisecond)
		if n := len(h.app.requests(run)); n != 0 {
			t.Fatalf("a suspended capability made %d calls", n)
		}
		// An unreadable registry pauses the same way.
		h.issuers.set(appauth.Issuer{}, appauth.ErrUnavailable)
		time.Sleep(time.Second)
		if n := len(h.app.requests(run)); n != 0 || !h.head(t, run).Present {
			t.Fatalf("an unreadable registry made %d calls or dropped the queue", n)
		}
		h.issuers.set(testIssuer(h.appURL), nil)
		h.waitDrained(t, run)
		got := kindsOf(h.app.requests(run))
		if fmt.Sprint(got) != fmt.Sprint([]string{"approval_requested", "approval_resolved/APPROVAL_OUTCOME_EXPIRED"}) {
			t.Fatalf("after resume = %v, want both in seq order", got)
		}
	})

	t.Run("TestSignalsRemovedDropped", func(t *testing.T) {
		reset(t)
		run := "run-removed"
		h.putRun(t, run)
		before := signalCounts(t, reader)["capability_off"]
		removed := testIssuer(h.appURL)
		delete(removed.Capabilities, appauth.CapSignals)
		h.issuers.set(removed, nil)
		h.request(t, run, "aw_1", "write_note", `{}`)
		h.waitDrained(t, run)
		if n := len(h.app.requests(run)); n != 0 {
			t.Fatalf("a removed capability made %d calls", n)
		}
		if got := signalCounts(t, reader)["capability_off"] - before; got != 1 {
			t.Fatalf("capability_off grew by %d, want 1", got)
		}
		var recs []audit.SignalRecord
		waitFor(t, 10*time.Second, "a capability_off audit record", func() bool {
			recs = h.signalAudits(t, run)
			return len(recs) > 0
		})
		if recs[0].Outcome != audit.SignalCapabilityOff {
			t.Fatalf("audit = %+v", recs)
		}
	})

	t.Run("TestCutoffUnknownNotDropped", func(t *testing.T) {
		reset(t)
		run := "run-cutoff-unknown"
		// Neither the run record nor the binding knows the maximum end.
		put := func(maxEnd int64) {
			if err := h.records.Put(context.Background(), run, runrecord.Record{
				TenantKey: h.tk, IssuerKey: tenancy.IssuerKeyFor(testIss), AT: "at_" + run,
				MJTI: "mjti-" + run, State: runrecord.StateRunning, MaxEnd: maxEnd,
			}); err != nil {
				t.Fatalf("put run record: %v", err)
			}
		}
		put(0)
		before := signalCounts(t, reader)["cutoff_unknown"]
		b := h.binding(run)
		b.MaxEnd = 0
		stopped, _ := runsignals.RunStopped(run, runsignals.ReasonPolicy)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayObject, "RunSignals", h.objKey(t, run), "Enqueue",
			runsignals.EnqueueInput{Binding: b, Signals: []runsignals.Signal{stopped}}, nil); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
		waitFor(t, 20*time.Second, "paused attempts", func() bool {
			return signalCounts(t, reader)["cutoff_unknown"]-before >= 2
		})
		if !h.head(t, run).Present || len(h.app.requests(run)) != 0 {
			t.Fatal("a signal with an unknown cutoff was dropped or sent")
		}
		// Once the maximum end is known, it is delivered.
		put(time.Now().Add(time.Hour).Unix())
		h.waitDrained(t, run)
		if n := len(h.app.requests(run)); n != 1 {
			t.Fatalf("app saw %d requests, want 1", n)
		}
	})

	t.Run("TestSignalsDroppedOnShred", func(t *testing.T) {
		t.Skip("R5: ShredRun/ShredThread")
	})

	t.Run("TestSignalAttemptsAndBacklog", func(t *testing.T) {
		reset(t)
		run := "run-backlog"
		h.putRun(t, run)
		// The run's binding names its own app, so its attempts and backlog
		// are apart from every other subtest's.
		const app = "app-backlog"
		scanner := &opsgauges.Scanner{Backlog: h.backlog, Apps: backlogApps{name: app}}
		attempts := func() map[string]int64 {
			out := map[string]int64{}
			for _, p := range reader() {
				if p.Name == "agentruntime.signals.attempts" && p.Labels["app"] == app {
					if p.Labels["kind"] != runsignals.KindRunStopped {
						t.Errorf("attempt kind = %q, want run_stopped", p.Labels["kind"])
					}
					out[p.Labels["outcome"]] += p.Value
				}
			}
			return out
		}
		scan := func() telemetry.OpsSnapshot {
			t.Helper()
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			if err := scanner.Scan(ctx); err != nil {
				t.Fatalf("Scan: %v", err)
			}
			return scanner.Snapshot()
		}
		appName := telemetry.AppNameFromRegistry(app)

		// App down.
		var up atomic.Bool
		h.app.setAnswer(run, func(int, *agentsv1.ReportRunSignalRequest) (agentsv1.ReportRunSignalResponse_Result, bool, bool) {
			if up.Load() {
				return agentsv1.ReportRunSignalResponse_RESULT_ACCEPTED, false, false
			}
			return 0, true, false
		})
		stop, err := runsignals.RunStopped(run, runsignals.ReasonFailed)
		if err != nil {
			t.Fatalf("RunStopped: %v", err)
		}
		b := h.binding(run)
		b.AppName = app
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		if err := testenv.RelayCall(ctx, &h.ing, testenv.RelayObject, "RunSignals", h.objKey(t, run), "Enqueue",
			runsignals.EnqueueInput{Binding: b, Signals: []runsignals.Signal{stop}}, nil); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
		waitFor(t, 30*time.Second, "two failed attempts", func() bool { return attempts()["failed"] >= 2 })
		first := scan()
		if got := first.SignalBacklog[appName]; got != 1 {
			t.Fatalf("backlog while the app is down = %d, want 1", got)
		}
		failedBefore := attempts()["failed"]
		time.Sleep(2 * time.Second)
		second := scan()
		if got := second.SignalBacklog[appName]; got != 1 {
			t.Fatalf("backlog while the app is still down = %d, want 1", got)
		}
		if a := attempts()["failed"]; a <= failedBefore {
			t.Fatalf("failed attempts did not grow while the app was down: %d then %d", failedBefore, a)
		}
		if o1, o2 := first.SignalOldestAge[appName], second.SignalOldestAge[appName]; o2 < o1+1.5 {
			t.Fatalf("oldest age did not grow with the wait: %.2fs then %.2fs", o1, o2)
		}

		// App up: delivered, the backlog is empty.
		up.Store(true)
		h.waitDrained(t, run)
		waitFor(t, 10*time.Second, "an empty backlog", func() bool { return scan().SignalBacklog[appName] == 0 })
		if got := scan().SignalOldestAge[appName]; got != 0 {
			t.Fatalf("oldest age with an empty backlog = %.2f, want 0", got)
		}
		got := attempts()
		if got["applied"] != 1 {
			t.Fatalf("applied attempts = %d, want 1 (%v)", got["applied"], got)
		}
		for outcome := range got {
			switch outcome {
			case "applied", "failed":
			default:
				t.Errorf("unexpected attempt outcome %q", outcome)
			}
		}
	})
}

// lockedWriter serialises writes from the handler goroutines.
type lockedWriter struct {
	w  *bytes.Buffer
	mu *sync.Mutex
}

func (l *lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}

func appKeyOf(iss string) string {
	return tenancy.IssuerKeyFor(iss).String()
}

// backlogApps is a registry with one app, for the backlog scanner.
type backlogApps struct{ name string }

func (a backlogApps) Issuers() []appauth.Issuer {
	return []appauth.Issuer{{Iss: "https://backlog.example", Name: a.name}}
}
