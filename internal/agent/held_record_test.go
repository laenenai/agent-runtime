package agent_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/approvalstate"
)

// TestHeldRecordMatches (R3 Task 16b, K1): only a decided record with the
// continuation's exact decision, action hash and approver authorises it.
func TestHeldRecordMatches(t *testing.T) {
	decided := approvalstate.Record{State: approvalstate.StateDecided, Decision: "approve", ActionHash: "h1", Approver: "idn_1"}
	if !agent.HeldRecordMatchesForTest(decided, "approve", "h1", "idn_1") {
		t.Fatal("a matching decided record was refused")
	}
	cases := map[string]struct {
		rec                      approvalstate.Record
		decision, hash, approver string
	}{
		"held":             {approvalstate.Record{State: approvalstate.StateHeld, Decision: "approve", ActionHash: "h1", Approver: "idn_1"}, "approve", "h1", "idn_1"},
		"pending":          {approvalstate.Record{State: approvalstate.StatePending, ActionHash: "h1"}, "approve", "h1", ""},
		"decision differs": {decided, "reject", "h1", "idn_1"},
		"hash differs":     {decided, "approve", "h2", "idn_1"},
		"approver differs": {decided, "approve", "h1", "idn_2"},
		"no hash":          {approvalstate.Record{State: approvalstate.StateDecided, Decision: "approve", Approver: "idn_1"}, "approve", "", "idn_1"},
	}
	for name, tc := range cases {
		if agent.HeldRecordMatchesForTest(tc.rec, tc.decision, tc.hash, tc.approver) {
			t.Errorf("%s: the record authorised the continuation", name)
		}
	}
}
