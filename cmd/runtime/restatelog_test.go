package main

import (
	"bytes"
	"log/slog"
	"strings"
	"testing"
)

// TestInvocationIDOnlyAtDebug (R3 Task 16c): the Restate endpoint's logger
// drops the SDK's invocationID attribute from every line above debug, whether
// it was attached with WithAttrs (as the SDK does) or on the record, and
// keeps it on a debug line.
func TestInvocationIDOnlyAtDebug(t *testing.T) {
	t.Parallel()
	var buf bytes.Buffer
	base := slog.NewJSONHandler(&buf, &slog.HandlerOptions{Level: slog.LevelDebug})
	log := slog.New(withoutInvocationIDs(base)).With("invocationID", "inv_SECRET1", "method", "SandboxSession/Do")

	log.Info("Handling invocation")
	log.Warn("Invocation returned a terminal failure", "invocationID", "inv_SECRET2")
	if out := buf.String(); strings.Contains(out, "inv_SECRET") || !strings.Contains(out, "SandboxSession/Do") {
		t.Fatalf("info/warn lines = %s, want the method and no invocation id", out)
	}
	buf.Reset()
	log.Debug("replay")
	if !strings.Contains(buf.String(), "inv_SECRET1") {
		t.Fatalf("debug line = %s, want the invocation id", buf.String())
	}
}
