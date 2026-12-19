package runsignals

import (
	"context"
	"errors"
	"time"

	"github.com/nats-io/nats.go/jetstream"
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/audit"
)

// AuditServiceName pins the registered audit service name.
const AuditServiceName = "RunSignalAudit"

// AuditService is the plain Restate service "RunSignalAudit". The outbox
// object sends it each anomaly record as a one-way message, so publishing
// never holds the object's lock; a failed publish is retried by Restate on
// this service's own invocation.
type AuditService struct {
	JS jetstream.JetStream
	// Publisher replaces audit.PublishSignal; nil uses it with JS.
	Publisher func(ctx context.Context, rec audit.SignalRecord) error
}

// ServiceName pins the registered service name.
func (a *AuditService) ServiceName() string { return AuditServiceName }

// Publish writes one signal audit record. The record's time is when the
// service first ran it, journaled so a retry keeps it.
func (a *AuditService) Publish(ctx restate.Context, rec audit.SignalRecord) error {
	at, err := restate.Run(ctx, func(restate.RunContext) (time.Time, error) {
		return time.Now().UTC(), nil
	})
	if err != nil {
		return err
	}
	rec.At = at
	_, err = restate.Run(ctx, func(rc restate.RunContext) (struct{}, error) {
		cctx, cancel := context.WithTimeout(rc, auditTimeout)
		defer cancel()
		publish := a.Publisher
		if publish == nil {
			if a.JS == nil {
				return struct{}{}, restate.TerminalErrorf("run signals: audit stream is not configured")
			}
			publish = func(ctx context.Context, rec audit.SignalRecord) error {
				return audit.PublishSignal(ctx, a.JS, rec)
			}
		}
		if err := publish(cctx, rec); err != nil {
			return struct{}{}, errors.New("run signals: publish the audit record")
		}
		return struct{}{}, nil
	})
	return err
}
