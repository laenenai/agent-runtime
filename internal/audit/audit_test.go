package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestSubject(t *testing.T) {
	t.Parallel()
	key := tenancy.KeyFor("https://tests.example", "t1")
	if got, want := audit.Subject(key), "audit."+key.String()+".run"; got != want {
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
	key := tenancy.KeyFor("https://tests.example", "t1")
	rec := audit.RunRecord{
		Schema:     audit.Schema,
		TenantKey:  key,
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
	if want := audit.Subject(key); msg.Subject != want {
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
	key := tenancy.KeyFor("https://tests.example", "t1")
	cases := []struct {
		name string
		rec  audit.RunRecord
		want error
	}{
		{name: "tenant key", rec: audit.RunRecord{Run: "r1"}, want: tenancy.ErrInvalidKey},
		{name: "run", rec: audit.RunRecord{TenantKey: key, Run: "../r1"}, want: natsx.ErrInvalidID},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			err := audit.Publish(ctx, js, tc.rec)
			if !errors.Is(err, tc.want) {
				t.Fatalf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

func TestInputSubject(t *testing.T) {
	t.Parallel()
	key := tenancy.KeyFor("https://tests.example", "t1")
	if got, want := audit.InputSubject(key), "audit."+key.String()+".input"; got != want {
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
	key := tenancy.KeyFor("https://tests.example", "t1")
	rec := audit.InputRecord{
		Schema:    audit.InputSchema,
		TenantKey: key,
		Thread:    "s1",
		Run:       "r1",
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
	if want := audit.InputSubject(key); msg.Subject != want {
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
		{Thread: "s1", Run: "r1"},
		{TenantKey: key, Thread: "a/b", Run: "r1"},
		{TenantKey: key, Thread: "s1", Run: "../r1"},
	} {
		if err := audit.PublishInput(ctx, js, bad); err == nil {
			t.Errorf("PublishInput(%+v) succeeded, want an invalid identifier error", bad)
		}
	}
}

// TestAuditSubjectsPerIssuer proves run, input and control records for two
// issuers with the same raw tenant id land on different audit subjects, and
// that neither a subject nor a stored record carries the raw tenant id.
func TestAuditSubjectsPerIssuer(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)

	const rawTenant = "acme-raw-tenant"
	keyA := tenancy.KeyFor("https://issuer-a.example", rawTenant)
	keyB := tenancy.KeyFor("https://issuer-b.example", rawTenant)
	if keyA == keyB {
		t.Fatalf("two issuers for the same tenant share key %q", keyA)
	}

	for i, key := range []tenancy.Key{keyA, keyB} {
		runID := fmt.Sprintf("r%d", i+1)
		if err := audit.Publish(ctx, js, audit.RunRecord{
			Schema:     audit.Schema,
			TenantKey:  key,
			Thread:     "s1",
			Run:        runID,
			StartedAt:  time.Unix(1, 0).UTC(),
			FinishedAt: time.Unix(2, 0).UTC(),
			Outcome:    audit.OutcomeFinished,
		}); err != nil {
			t.Fatalf("Publish(%q): %v", key, err)
		}
		if err := audit.PublishInput(ctx, js, audit.InputRecord{
			Schema:    audit.InputSchema,
			TenantKey: key,
			Thread:    "s1",
			Run:       runID,
		}); err != nil {
			t.Fatalf("PublishInput(%q): %v", key, err)
		}
		if err := audit.PublishControl(ctx, js, audit.ControlRecord{
			Schema:    audit.ControlSchema,
			Action:    audit.ActionStop,
			Kind:      "tool",
			Name:      "python",
			TenantKey: key,
			Reason:    "test",
			By:        "u1",
			At:        time.Unix(1, 0).UTC(),
		}, uint64(i+1)); err != nil {
			t.Fatalf("PublishControl(%q): %v", key, err)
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
	seen := map[string]bool{}
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		msg, err := stream.GetMsg(ctx, seq)
		if err != nil {
			continue
		}
		seen[msg.Subject] = true
		if strings.Contains(string(msg.Data), rawTenant) || strings.Contains(string(msg.Data), `"tenant"`) {
			t.Errorf("record on %q carries the raw tenant: %s", msg.Subject, msg.Data)
		}
	}

	for _, key := range []tenancy.Key{keyA, keyB} {
		for _, subject := range []string{
			audit.Subject(key),
			audit.InputSubject(key),
			audit.ControlSubject(key),
		} {
			if !seen[subject] {
				t.Errorf("no record arrived on %q; subjects = %v", subject, seen)
			}
			if strings.Contains(subject, rawTenant) {
				t.Errorf("subject %q carries the raw tenant id", subject)
			}
		}
	}
	if audit.Subject(keyA) == audit.Subject(keyB) ||
		audit.InputSubject(keyA) == audit.InputSubject(keyB) ||
		audit.ControlSubject(keyA) == audit.ControlSubject(keyB) {
		t.Errorf("two issuers for the same tenant collide on an audit subject")
	}
}
