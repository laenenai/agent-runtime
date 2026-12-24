package main

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

func TestPercentileUsesNearestRank(t *testing.T) {
	t.Parallel()

	samples := []time.Duration{4 * time.Second, time.Second, 3 * time.Second, 2 * time.Second}
	for _, tc := range []struct {
		name string
		p    float64
		want time.Duration
	}{
		{name: "p50", p: 0.50, want: 2 * time.Second},
		{name: "p99", p: 0.99, want: 4 * time.Second},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			if got := percentile(samples, tc.p); got != tc.want {
				t.Errorf("percentile(%v) = %v, want %v", tc.p, got, tc.want)
			}
		})
	}
}

func TestPercentileEmpty(t *testing.T) {
	t.Parallel()
	if got := percentile(nil, 0.99); got != 0 {
		t.Fatalf("percentile(empty) = %v, want zero", got)
	}
}

func TestSpoolByteTotal(t *testing.T) {
	t.Parallel()
	if got := spoolByteTotal([]int64{128, 0, 512}); got != 640 {
		t.Fatalf("spoolByteTotal = %d, want 640", got)
	}
}

func TestSpoolSampleKeepsHighWater(t *testing.T) {
	t.Parallel()
	start := time.Unix(100, 0)
	var sample spoolSample
	sample.observe(128, start.Add(time.Second))
	sample.observe(0, start.Add(10*time.Second))
	if sample.bytes != 128 {
		t.Fatalf("high-water bytes = %d, want 128 after spool deletion", sample.bytes)
	}
	if got := sample.at.Sub(start); got != time.Second {
		t.Fatalf("high-water timestamp = %v, want 1s", got)
	}
}

func TestCurrentSpoolBytesReportsStatErrors(t *testing.T) {
	dir := t.TempDir()
	oldDir, oldStat := spoolDir, statFile
	spoolDir = dir
	statFile = func(string) (os.FileInfo, error) { return nil, errors.New("injected stat failure") }
	t.Cleanup(func() { spoolDir, statFile = oldDir, oldStat })
	if err := os.WriteFile(filepath.Join(dir, "sandboxd-output-test.log"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := currentSpoolBytes(); err == nil || !strings.Contains(err.Error(), "injected stat failure") {
		t.Fatalf("currentSpoolBytes error = %v, want injected stat failure", err)
	}
}

func TestRunF1WithCleanupStopsWriterBeforeRemoteCleanupOnStartError(t *testing.T) {
	t.Parallel()

	startErr := errors.New("post-publication command-start failure")
	var events []string
	err := runF1WithCleanup(
		func() { events = append(events, "direct-stop") },
		func() { events = append(events, "remote-cleanup") },
		func() error { return startErr },
	)
	if !errors.Is(err, startErr) {
		t.Fatalf("runF1WithCleanup error = %v, want command-start failure", err)
	}
	if got := strings.Join(events, ","); got != "direct-stop,remote-cleanup" {
		t.Fatalf("cleanup order = %q, want direct stop before remote cleanup", got)
	}
}

func TestRunF1ObservationStopsAtSpoolCeiling(t *testing.T) {
	t.Parallel()

	ticks := make(chan time.Time, 1)
	ticks <- time.Unix(100, 0)
	stopped := false
	sample, reason, err := runF1Observation(
		context.Background(), ticks, time.After(50*time.Millisecond),
		func() (int64, error) { return (2 << 30) + 1, nil },
		func() error { stopped = true; return nil },
	)
	if err != nil {
		t.Fatalf("runF1Observation: %v", err)
	}
	if !stopped {
		t.Fatal("spool producer was not stopped")
	}
	if reason != "1 GiB conservative stop" {
		t.Fatalf("stop reason = %q, want the spool size ceiling", reason)
	}
	if sample.bytes <= 2<<30 {
		t.Fatalf("observed spool bytes = %d, want more than 2 GiB", sample.bytes)
	}
}

func TestRunF1ObservationStopsWriterOnReadError(t *testing.T) {
	t.Parallel()

	readErr := errors.New("injected spool read failure")
	ticks := make(chan time.Time, 1)
	ticks <- time.Unix(100, 0)
	stopped := false
	_, _, err := runF1Observation(
		context.Background(), ticks, time.After(time.Second),
		func() (int64, error) { return 0, readErr },
		func() error { stopped = true; return nil },
	)
	if !errors.Is(err, readErr) {
		t.Fatalf("runF1Observation error = %v, want injected read failure", err)
	}
	if !stopped {
		t.Fatal("spool producer was not stopped after the read error")
	}
}

func TestLabSessionCloseWithoutThreadKey(t *testing.T) {
	t.Parallel()
	if err := (&labSession{}).close(); err != nil {
		t.Fatalf("close before thread key initialization: %v", err)
	}
}

type successfulColdStartVM struct{}

func (successfulColdStartVM) Envd() *envd.Client            { return nil }
func (successfulColdStartVM) Destroy(context.Context) error { return nil }

func TestDestroyColdStartVMRemovesJailAfterSuccessfulDestroy(t *testing.T) {
	base := t.TempDir()
	t.Setenv("FC_CHROOT_BASE", base)
	t.Setenv("FC_FIRECRACKER", filepath.Join(base, "firecracker"))
	jail := filepath.Join(base, "firecracker", "coldtest")
	if err := os.MkdirAll(filepath.Join(jail, "root"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := destroyColdStartVM(t.Context(), successfulColdStartVM{}, "coldtest"); err != nil {
		t.Fatalf("destroyColdStartVM: %v", err)
	}
	if _, err := os.Stat(jail); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("cold-start jail still exists after successful Destroy: %v", err)
	}
}

type recordingColdStartVM struct {
	destroys int
}

func (*recordingColdStartVM) Envd() *envd.Client { return nil }
func (v *recordingColdStartVM) Destroy(context.Context) error {
	v.destroys++
	return nil
}

type successfulColdStartManager struct {
	vm node.VM
}

func (m successfulColdStartManager) Start(context.Context, node.VMSpec) (node.VM, error) {
	return m.vm, nil
}

func TestColdStartSampleDestroysVMWhenEmitFails(t *testing.T) {
	base := t.TempDir()
	t.Setenv("FC_CHROOT_BASE", base)
	t.Setenv("FC_FIRECRACKER", filepath.Join(base, "firecracker"))
	emitErr := errors.New("injected result emission failure")
	vm := &recordingColdStartVM{}
	_, err := runColdStartSample(
		t.Context(), successfulColdStartManager{vm: vm}, "coldemit", 1,
		func(any) error { return emitErr },
	)
	if !errors.Is(err, emitErr) {
		t.Fatalf("runColdStartSample error = %v, want injected emission failure", err)
	}
	if vm.destroys != 1 {
		t.Fatalf("VM Destroy calls = %d, want 1 after emission failure", vm.destroys)
	}
}

func TestF1OutcomeUsesCommandResultError(t *testing.T) {
	t.Parallel()
	res := proto.Result{Error: "sandboxd: exec failed", FullOutputKey: "outputs/f1abc/job1.log"}
	got := newF1Outcome(res, nil, errors.New("injected delete failure"))
	if got.CommandError != "sandboxd: exec failed" {
		t.Fatalf("command error = %q, want the result error even without a transport error", got.CommandError)
	}
	if !got.FullOutputKeyReturned {
		t.Fatal("full-output key presence was lost")
	}
	if got.OutputObjectCleanup != "injected delete failure" {
		t.Fatalf("output cleanup error = %q, want injected delete failure", got.OutputObjectCleanup)
	}
}

func TestRunConformanceUsesUnchangedNodeTest(t *testing.T) {
	dir := t.TempDir()
	argsFile := filepath.Join(dir, "args")
	script := filepath.Join(dir, "node.test")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nprintf '%s\\n' \"$@\" > \"$CONFORMANCE_ARGS_FILE\"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(script, 0o700); err != nil { // #nosec G302 -- the node.test stand-in must be executable.
		t.Fatal(err)
	}
	t.Setenv("CONFORMANCE_ARGS_FILE", argsFile)
	t.Setenv("FC_CHROOT_BASE", filepath.Join(dir, "jails"))
	t.Setenv("FC_FIRECRACKER", filepath.Join(dir, "firecracker"))
	oldBinary := nodeTestBinary
	nodeTestBinary = script
	t.Cleanup(func() { nodeTestBinary = oldBinary })

	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second) // a hang ceiling only; the stand-in exits at once, but full-gate load starved 5s
	defer cancel()
	var output strings.Builder
	if err := runConformance(ctx, &output); err != nil {
		t.Fatalf("runConformance: %v", err)
	}
	data, err := os.ReadFile(argsFile) // #nosec G304 -- argsFile is inside this test's t.TempDir.
	if err != nil {
		t.Fatal(err)
	}
	want := "-test.v\n-test.count=1\n-test.timeout=14m\n-test.run=TestFirecracker\n"
	if string(data) != want {
		t.Fatalf("node.test args = %q, want %q", data, want)
	}
}
