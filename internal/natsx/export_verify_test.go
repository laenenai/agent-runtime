package natsx

import (
	"testing"
	"time"

	"github.com/nats-io/nats.go"
)

// This file is the test-only bridge for this package's external tests
// (package natsx_test): it exposes the verified writer's lost-commit-ack
// injection, which the external finalize tests need and cannot reach —
// verifiedPublishTestHook is deliberately unexported. A _test.go file is
// never compiled into the library, so nothing here is public API.

// ArmVerifiedCommitAckLoss makes the next verified write's commit — its
// meta publish — go out without a reply subject, and shortens the
// publisher's acknowledgement wait, so the server ingests and commits the
// meta while its writer can never see the acknowledgement: the
// lost-commit-ack class a finalize must reconcile instead of destroying
// the committed object. The disarm — also run on cleanup — restores both.
func ArmVerifiedCommitAckLoss(t *testing.T) (disarm func()) {
	t.Helper()
	armVerifiedAckWait(t, 250*time.Millisecond)
	previous := verifiedPublishTestHook
	armed := true
	verifiedPublishTestHook = func(m *nats.Msg) {
		if !armed || !isMetaPublishSubject(m.Subject) {
			return
		}
		armed = false
		m.Reply = ""
	}
	disarm = func() {
		armed = false
		verifiedPublishTestHook = previous
	}
	t.Cleanup(disarm)
	return disarm
}
