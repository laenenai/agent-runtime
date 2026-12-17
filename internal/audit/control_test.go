package audit_test

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestControlSubject(t *testing.T) {
	t.Parallel()
	key := tenancy.KeyFor("https://tests.example", "t1")
	tests := []struct {
		key  tenancy.Key
		want string
	}{
		{key: key, want: "audit." + key.String() + ".control"},
		{key: tenancy.Key{}, want: "audit._global.control"},
	}
	for _, tt := range tests {
		if got := audit.ControlSubject(tt.key); got != tt.want {
			t.Errorf("ControlSubject(%q) = %q, want %q", tt.key, got, tt.want)
		}
	}
}

// TestPublishControlDedups proves the message ID is the control store's
// revision, so retrying one change is a no-op while another change is kept.
func TestPublishControlDedups(t *testing.T) {
	t.Parallel()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	until := time.Unix(200, 0).UTC()
	key := tenancy.KeyFor("https://tests.example", "t1")
	rec := audit.ControlRecord{
		Schema:    audit.ControlSchema,
		Action:    audit.ActionStop,
		Kind:      "tool",
		Name:      "python",
		TenantKey: key,
		Reason:    "INC-1",
		By:        "u1",
		At:        time.Unix(100, 0).UTC(),
		Until:     &until,
	}

	if err := audit.PublishControl(ctx, js, rec, 7); err != nil {
		t.Fatalf("PublishControl: %v", err)
	}
	if err := audit.PublishControl(ctx, js, rec, 7); err != nil {
		t.Fatalf("PublishControl retry: %v", err)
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
		t.Fatalf("AUDIT_EVENTS holds %d messages, want 1 after republishing revision 7", info.State.Msgs)
	}

	msg, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(key))
	if err != nil {
		t.Fatalf("GetLastMsgForSubject: %v", err)
	}
	if want := "control/7"; msg.Header.Get("Nats-Msg-Id") != want {
		t.Errorf("Nats-Msg-Id = %q, want %q", msg.Header.Get("Nats-Msg-Id"), want)
	}
	var stored audit.ControlRecord
	if err := json.Unmarshal(msg.Data, &stored); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if stored.Action != audit.ActionStop || stored.Name != "python" || stored.TenantKey != key {
		t.Errorf("stored record = %+v, want the stop's scope", stored)
	}

	// A different change with a different revision is a different message.
	rec.Action = audit.ActionResume
	if err := audit.PublishControl(ctx, js, rec, 8); err != nil {
		t.Fatalf("PublishControl resume: %v", err)
	}
	info, err = stream.Info(ctx)
	if err != nil {
		t.Fatalf("Info: %v", err)
	}
	if info.State.Msgs != 2 {
		t.Errorf("AUDIT_EVENTS holds %d messages, want 2 after a distinct revision", info.State.Msgs)
	}
}

// TestPublishControlRejectsInvalidTenant proves a malformed stored tenant_key
// is refused: it cannot even be decoded into a tenancy.Key, so it can never
// become a control subject.
func TestPublishControlRejectsInvalidTenant(t *testing.T) {
	t.Parallel()

	var rec audit.ControlRecord
	err := json.Unmarshal([]byte(`{"schema":"agent-runtime.audit.control.v1","tenant_key":"a.>"}`), &rec)
	if !errors.Is(err, tenancy.ErrInvalidKey) {
		t.Fatalf("unmarshal ControlRecord with a malformed tenant key = %v, want %v", err, tenancy.ErrInvalidKey)
	}
}
