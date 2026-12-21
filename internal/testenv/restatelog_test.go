package testenv_test

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/testenv"
)

// logProbe logs one INFO line from inside its invocation, through the SDK's
// invocation logger (which carries the invocation id as an attribute).
type logProbe struct{}

func (logProbe) ServiceName() string { return "LogProbe" }

func (logProbe) Hello(ctx restate.Context) error {
	ctx.Log().Info("log probe: hello")
	ctx.Log().Debug("log probe: debug")
	return nil
}

// helloAttempts counts Busy's attempts: the first fails retryably.
var helloAttempts atomic.Int32

// Busy exercises the SDK and its wasm core on the paths that log on their
// own: a retryable failure (a retry), a suspension on a timer and a
// journaled step, then completes.
func (logProbe) Busy(ctx restate.Context) error {
	if _, err := restate.Run(ctx, func(restate.RunContext) (string, error) { return "step", nil }); err != nil {
		return err
	}
	if helloAttempts.Add(1) == 1 {
		return errors.New("log probe: transient failure")
	}
	if err := restate.Sleep(ctx, 200*time.Millisecond); err != nil {
		return err
	}
	ctx.Log().Debug("log probe: busy done")
	return nil
}

// syncBuffer is a goroutine-safe log sink.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestNoInvocationIDsAtInfo (R3 Task 16h, extending 16c's
// TestInvocationIDOnlyAtDebug): the Restate SDK endpoint testenv serves logs
// through the same invocation-id filter as cmd/runtime, so the shared test
// logs never carry an invocation id above DEBUG, and a DEBUG line still does.
// Not parallel: it swaps the default logger the SDK endpoint picks up.
func TestNoInvocationIDsAtInfo(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker for Restate")
	}
	sink := &syncBuffer{}
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewJSONHandler(sink, &slog.HandlerOptions{Level: slog.LevelDebug})))
	t.Cleanup(func() { slog.SetDefault(prev) })

	ing := testenv.RestateEndpoint(t, restate.Reflect(logProbe{}))
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()
	var sent struct {
		InvocationID string `json:"invocationId"`
	}
	if err := ing.Send(ctx, "LogProbe", "", "Hello", nil, &sent); err != nil {
		t.Fatalf("send Hello: %v", err)
	}
	var busy struct {
		InvocationID string `json:"invocationId"`
	}
	if err := ing.Send(ctx, "LogProbe", "", "Busy", nil, &busy); err != nil {
		t.Fatalf("send Busy: %v", err)
	}
	if sent.InvocationID == "" {
		t.Fatal("no invocation id from /send")
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && (!strings.Contains(sink.String(), "log probe: debug") || !strings.Contains(sink.String(), "log probe: busy done")) {
		time.Sleep(100 * time.Millisecond)
	}
	var info, debug int
	for _, line := range strings.Split(sink.String(), "\n") {
		if line == "" {
			continue
		}
		isDebug := strings.Contains(line, `"level":"DEBUG"`)
		if isDebug {
			debug++
		} else {
			info++
		}
		if !isDebug && strings.Contains(line, sent.InvocationID) {
			t.Errorf("a line above DEBUG carries the invocation id: %s", strings.ReplaceAll(line, sent.InvocationID, "<invocation id>"))
		}
		// Any invocation id, in an attribute or in the message text of the
		// SDK's or its wasm core's own lines (retry, suspension).
		if !isDebug && (strings.Contains(line, busy.InvocationID) || strings.Contains(line, "inv_1")) {
			t.Errorf("a line above DEBUG carries an invocation id: %s", invIDPattern.ReplaceAllString(line, "inv_<id>"))
		}
		if strings.Contains(line, "log probe: debug") && !strings.Contains(line, sent.InvocationID) {
			t.Errorf("the DEBUG line lost the invocation id: %s", line)
		}
	}
	if !strings.Contains(sink.String(), "log probe: busy done") {
		t.Fatalf("Busy never finished")
	}
	if !strings.Contains(sink.String(), "transient failure") {
		t.Fatalf("the retry was never logged, so the core's retry path was not covered")
	}
	if !strings.Contains(sink.String(), "log probe: hello") {
		t.Fatalf("the handler's INFO line never reached the log (%d info, %d debug lines)", info, debug)
	}
}

var invIDPattern = regexp.MustCompile(`inv_[0-9A-Za-z]+`)
