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

// TestPublishAppControl proves app controls have their own validated jti
// namespace, reject non-tenant scopes and unknown actions, and dedupe retries.
func TestPublishAppControl(t *testing.T) {
	t.Parallel()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	_, js := testenv.NATS(t)
	key := tenancy.KeyFor("https://tests.example", "t1")
	rec := audit.ControlRecord{
		Schema: audit.ControlSchema, Action: audit.ActionStop, Kind: "tool", Name: "app/guarded",
		TenantKey: key, Reason: "incident", By: "app:https://tests.example", At: time.Unix(100, 0).UTC(),
	}

	t.Run("refuses invalid input", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			rec  audit.ControlRecord
			jti  string
			want error
		}{
			{name: "tenant key", rec: audit.ControlRecord{Action: audit.ActionStop}, jti: "jti1", want: tenancy.ErrInvalidKey},
			{name: "action", rec: rec, jti: "jti1"},
			{name: "jti", rec: rec, jti: "../jti", want: natsx.ErrInvalidID},
		} {
			t.Run(tc.name, func(t *testing.T) {
				candidate := tc.rec
				if tc.name == "action" {
					candidate.Action = "cancel_run"
				}
				err := audit.PublishAppControl(ctx, js, candidate, tc.jti)
				if err == nil {
					t.Fatal("PublishAppControl succeeded, want refusal")
				}
				if tc.want != nil && !errors.Is(err, tc.want) {
					t.Errorf("error = %v, want %v", err, tc.want)
				}
			})
		}
	})

	if err := audit.PublishAppControl(ctx, js, rec, "app-control-jti"); err != nil {
		t.Fatalf("PublishAppControl: %v", err)
	}
	if err := audit.PublishAppControl(ctx, js, rec, "app-control-jti"); err != nil {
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
		t.Fatalf("audit messages = %d after duplicate jti, want one", info.State.Msgs)
	}
	msg, err := stream.GetLastMsgForSubject(ctx, audit.ControlSubject(key))
	if err != nil {
		t.Fatalf("control message: %v", err)
	}
	if msg.Header.Get("Nats-Msg-Id") != "appcontrol/app-control-jti" {
		t.Errorf("Nats-Msg-Id = %q, want appcontrol/app-control-jti", msg.Header.Get("Nats-Msg-Id"))
	}
	var stored audit.ControlRecord
	if err := json.Unmarshal(msg.Data, &stored); err != nil {
		t.Fatalf("decode record: %v", err)
	}
	if stored.Action != audit.ActionStop || stored.By != rec.By || stored.TenantKey != key {
		t.Errorf("stored record = %+v, want the app stop", stored)
	}
}
