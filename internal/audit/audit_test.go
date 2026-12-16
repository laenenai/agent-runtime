package audit_test

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestSubject(t *testing.T) {
	t.Parallel()
	if got, want := audit.Subject("t1"), "audit.t1.run"; got != want {
		t.Fatalf("Subject = %q, want %q", got, want)
	}
}

// TestRecordHasNoContentFields enforces the record's central invariant: it has
// no field, at any depth, that could carry message text, tool arguments, tool
// output or a file name.
func TestRecordHasNoContentFields(t *testing.T) {
	t.Parallel()

	forbidden := map[string]bool{
		"Content":   true,
		"Text":      true,
		"Arguments": true,
		"Messages":  true,
		"Output":    true,
	}
	seen := map[reflect.Type]bool{}
	var walk func(reflect.Type, string)
	walk = func(typ reflect.Type, path string) {
		for {
			switch typ.Kind() {
			case reflect.Pointer, reflect.Slice, reflect.Array, reflect.Map:
				typ = typ.Elem()
				continue
			}
			break
		}
		if typ.Kind() != reflect.Struct || seen[typ] {
			return
		}
		seen[typ] = true
		for i := 0; i < typ.NumField(); i++ {
			field := typ.Field(i)
			if forbidden[field.Name] {
				t.Errorf("%s.%s can hold content; audit records must carry none", path, field.Name)
			}
			walk(field.Type, path+"."+field.Name)
		}
	}
	walk(reflect.TypeOf(audit.RunRecord{}), "RunRecord")
}

// TestPublishDedups proves the record's message ID is the run, so a run that
// republishes its record after a crash leaves one message, not two.
func TestPublishDedups(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	rec := audit.RunRecord{
		Schema:     audit.Schema,
		Tenant:     "t1",
		Thread:     "s1",
		Run:        "r1",
		StartedAt:  time.Unix(1, 0).UTC(),
		FinishedAt: time.Unix(2, 0).UTC(),
		Outcome:    audit.OutcomeFinished,
	}

	for i := 0; i < 2; i++ {
		if err := audit.Publish(ctx, js, rec); err != nil {
			t.Fatalf("Publish %d: %v", i+1, err)
		}
	}

	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.State.Msgs != 1 {
		t.Fatalf("AUDIT_EVENTS holds %d messages, want 1 after publishing the same run twice", info.State.Msgs)
	}

	msg, err := stream.GetMsg(ctx, info.State.LastSeq)
	if err != nil {
		t.Fatalf("GetMsg: %v", err)
	}
	if want := "audit.t1.run"; msg.Subject != want {
		t.Errorf("message subject = %q, want %q", msg.Subject, want)
	}
	var stored audit.RunRecord
	if err := json.Unmarshal(msg.Data, &stored); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if stored.Run != rec.Run || stored.Outcome != rec.Outcome {
		t.Errorf("stored record = %+v, want run %q outcome %q", stored, rec.Run, rec.Outcome)
	}
}

// TestPublishRejectsInvalidIDs proves every identifier that reaches the
// subject or the message ID is validated before the publish.
func TestPublishRejectsInvalidIDs(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	_, js := testenv.NATS(t)
	cases := []struct {
		name string
		rec  audit.RunRecord
	}{
		{name: "tenant", rec: audit.RunRecord{Tenant: "a.b", Run: "r1"}},
		{name: "run", rec: audit.RunRecord{Tenant: "t1", Run: "../r1"}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := audit.Publish(ctx, js, tc.rec)
			if err == nil {
				t.Fatal("want an error for an invalid identifier")
			}
			if !strings.Contains(err.Error(), "invalid identifier") {
				t.Errorf("error = %v, want it to mention the invalid identifier", err)
			}
		})
	}
}

func TestInputSubject(t *testing.T) {
	t.Parallel()
	if got, want := audit.InputSubject("t1"), "audit.t1.input"; got != want {
		t.Fatalf("InputSubject = %q, want %q", got, want)
	}
}

// TestPublishInput proves an intake record lands on the tenant's input subject
// exactly once, carries only the file names, sizes and plaintext digests, and
// validates every identifier before it reaches the subject or message ID.
func TestPublishInput(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	rec := audit.InputRecord{
		Schema: audit.InputSchema,
		Tenant: "t1",
		Thread: "s1",
		Run:    "r1",
		Files: []audit.InputFileRecord{
			{Name: "a.pdf", Size: 10, SHA256: strings.Repeat("a", 64)},
		},
	}
	for i := 0; i < 2; i++ {
		if err := audit.PublishInput(ctx, js, rec); err != nil {
			t.Fatalf("PublishInput %d: %v", i+1, err)
		}
	}

	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("Stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.State.Msgs != 1 {
		t.Fatalf("AUDIT_EVENTS holds %d messages, want 1 after publishing the same intake twice", info.State.Msgs)
	}
	msg, err := stream.GetMsg(ctx, info.State.LastSeq)
	if err != nil {
		t.Fatalf("GetMsg: %v", err)
	}
	if want := "audit.t1.input"; msg.Subject != want {
		t.Errorf("message subject = %q, want %q", msg.Subject, want)
	}
	var stored audit.InputRecord
	if err := json.Unmarshal(msg.Data, &stored); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if stored.Run != rec.Run || len(stored.Files) != 1 || stored.Files[0].Name != "a.pdf" {
		t.Errorf("stored record = %+v, want run %q with a.pdf", stored, rec.Run)
	}

	for _, bad := range []audit.InputRecord{
		{Tenant: "a.b", Thread: "s1", Run: "r1"},
		{Tenant: "t1", Thread: "a/b", Run: "r1"},
		{Tenant: "t1", Thread: "s1", Run: "../r1"},
	} {
		if err := audit.PublishInput(ctx, js, bad); err == nil {
			t.Errorf("PublishInput(%+v) succeeded, want an invalid identifier error", bad)
		}
	}
}
