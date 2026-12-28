package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/appcontrols"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

var appControlMessageIDPattern = regexp.MustCompile(`^appcontrol/[0-9a-f]{32}$`)

func appControlAuditRecord(key tenancy.Key) audit.ControlRecord {
	return audit.ControlRecord{
		Schema: audit.ControlSchema, Action: audit.ActionStop, Kind: "tool", Name: "app/guarded",
		TenantKey: key, Reason: "incident", By: "app:https://tests.example", At: time.Unix(100, 0).UTC(),
	}
}

// TestPublishAppControlDedupesCommandIdentity proves a re-signed command's
// identity, not its JTI, determines its message ID and duplicate publish.
func TestPublishAppControlDedupesCommandIdentity(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	key := tenancy.KeyFor("https://tests.example", "t1")
	stopKey := appcontrols.StopKey(key, "tool", "app/guarded", "", "")
	rec := appControlAuditRecord(key)
	rec.CausationID = "first.jti:opaque"

	if err := audit.PublishAppControl(ctx, js, rec, stopKey, 7); err != nil {
		t.Fatalf("PublishAppControl: %v", err)
	}
	rec.CausationID = "a-different-jti"
	if err := audit.PublishAppControl(ctx, js, rec, stopKey, 7); err != nil {
		t.Fatalf("PublishAppControl retry: %v", err)
	}
	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("audit stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("audit stream info: %v", err)
	}
	if info.State.Msgs != 1 {
		t.Fatalf("audit messages = %d after duplicate command, want one", info.State.Msgs)
	}
	msg, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(key))
	if err != nil {
		t.Fatalf("control message: %v", err)
	}
	const wantID = "appcontrol/92a02b12e7c4f1797e3a438b7cba9e47"
	if got := msg.Header.Get("Nats-Msg-Id"); got != wantID {
		t.Errorf("Nats-Msg-Id = %q, want independently derived %q", got, wantID)
	}
	if got := msg.Header.Get("Nats-Msg-Id"); !appControlMessageIDPattern.MatchString(got) {
		t.Errorf("Nats-Msg-Id = %q, want appcontrol/<32 lowercase hex>", got)
	}
	var stored audit.ControlRecord
	if err := json.Unmarshal(msg.Data, &stored); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if stored.Action != audit.ActionStop || stored.By != rec.By || stored.TenantKey != key {
		t.Errorf("stored record = %+v, want the app stop", stored)
	}
	if stored.CausationID != "first.jti:opaque" {
		t.Errorf("causation id = %q, want the first publishing command's jti", stored.CausationID)
	}
}

// TestPublishAppControlScopesMessageIDToTenantKey proves identical tenant ids,
// targets and seqs under different issuers cannot dedupe each other.
func TestPublishAppControlScopesMessageIDToTenantKey(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	keyA := tenancy.KeyFor("https://first.example", "t1")
	keyB := tenancy.KeyFor("https://second.example", "t1")
	stopKey := appcontrols.StopKey(keyA, "tool", "app/guarded", "", "")
	if err := audit.PublishAppControl(ctx, js, appControlAuditRecord(keyA), stopKey, 7); err != nil {
		t.Fatalf("publish first tenant: %v", err)
	}
	if err := audit.PublishAppControl(ctx, js, appControlAuditRecord(keyB), stopKey, 7); err != nil {
		t.Fatalf("publish second tenant: %v", err)
	}
	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("audit stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("audit stream info: %v", err)
	}
	if info.State.Msgs != 2 {
		t.Fatalf("audit messages = %d, want both tenant records", info.State.Msgs)
	}
	msgA, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(keyA))
	if err != nil {
		t.Fatalf("first tenant message: %v", err)
	}
	msgB, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(keyB))
	if err != nil {
		t.Fatalf("second tenant message: %v", err)
	}
	if msgA.Header.Get("Nats-Msg-Id") == msgB.Header.Get("Nats-Msg-Id") {
		t.Errorf("different tenant keys share message id %q", msgA.Header.Get("Nats-Msg-Id"))
	}
}

// TestPublishAppControlSequencesHaveDistinctMessageIDs proves different
// decisions for one target cannot dedupe each other.
func TestPublishAppControlSequencesHaveDistinctMessageIDs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	key := tenancy.KeyFor("https://tests.example", "t1")
	stopKey := appcontrols.StopKey(key, "tool", "app/guarded", "", "")
	if err := audit.PublishAppControl(ctx, js, appControlAuditRecord(key), stopKey, 7); err != nil {
		t.Fatalf("publish seq 7: %v", err)
	}
	if err := audit.PublishAppControl(ctx, js, appControlAuditRecord(key), stopKey, 8); err != nil {
		t.Fatalf("publish seq 8: %v", err)
	}
	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("audit stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("audit stream info: %v", err)
	}
	if info.State.Msgs != 2 {
		t.Fatalf("audit messages = %d, want both seq records", info.State.Msgs)
	}
	first, err := stream.GetMsg(ctx, info.State.FirstSeq)
	if err != nil {
		t.Fatalf("first message: %v", err)
	}
	last, err := stream.GetMsg(ctx, info.State.LastSeq)
	if err != nil {
		t.Fatalf("last message: %v", err)
	}
	if first.Header.Get("Nats-Msg-Id") == last.Header.Get("Nats-Msg-Id") {
		t.Errorf("different seqs share message id %q", first.Header.Get("Nats-Msg-Id"))
	}
}

func TestPublishAppControlRefusesInvalidInput(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	key := tenancy.KeyFor("https://tests.example", "t1")
	stopKey := appcontrols.StopKey(key, "tool", "app/guarded", "", "")
	for _, tc := range []struct {
		name    string
		rec     audit.ControlRecord
		stopKey string
		seq     uint64
		want    error
	}{
		{name: "tenant key", rec: audit.ControlRecord{Action: audit.ActionStop}, stopKey: stopKey, seq: 1, want: tenancy.ErrInvalidKey},
		{name: "action", rec: appControlAuditRecord(key), stopKey: stopKey, seq: 1},
		{name: "empty stop key", rec: appControlAuditRecord(key), seq: 1},
		{name: "malformed stop key", rec: appControlAuditRecord(key), stopKey: "not-a-stop-key", seq: 1},
		{name: "zero seq", rec: appControlAuditRecord(key), stopKey: stopKey},
	} {
		t.Run(tc.name, func(t *testing.T) {
			candidate := tc.rec
			if tc.name == "action" {
				candidate.Action = "cancel_run"
			}
			err := audit.PublishAppControl(ctx, js, candidate, tc.stopKey, tc.seq)
			if err == nil {
				t.Fatal("PublishAppControl succeeded, want refusal")
			}
			if tc.want != nil && !errors.Is(err, tc.want) {
				t.Errorf("error = %v, want %v", err, tc.want)
			}
		})
	}
}

// TestPublishAppControlAcceptsOpaqueCausationIDs proves contract-valid JTIs
// are correlation data, not identifiers validated for use in a NATS subject.
func TestPublishAppControlAcceptsOpaqueCausationIDs(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	key := tenancy.KeyFor("https://tests.example", "t1")
	stopKey := appcontrols.StopKey(key, "tool", "app/guarded", "", "")
	for i, jti := range []string{"a.b:c", "colon:only", strings.Repeat("j", 100)} {
		rec := appControlAuditRecord(key)
		rec.CausationID = jti
		if err := audit.PublishAppControl(ctx, js, rec, stopKey, uint64(i+1)); err != nil { //nolint:gosec // three fixed cases
			t.Fatalf("PublishAppControl with causation id length %d: %v", len(jti), err)
		}
	}
	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("audit stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("audit stream info: %v", err)
	}
	if info.State.Msgs != 3 {
		t.Errorf("audit messages = %d, want one for each opaque causation id", info.State.Msgs)
	}
}
