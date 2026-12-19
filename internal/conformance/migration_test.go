package conformance_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/conformance"
)

// migrationCovered maps the one-protocol migration's runtime and both-side
// conformance IDs to the Go tests that prove them. A migration case whose
// behaviour lands only in a later phase (R3/R5) stays in migrationPending and
// must remain a stub in tests.yaml.
var migrationCovered = map[string][]string{
	"CUT-1": {"internal/appauth.TestOldTypRefused"},
	"CAP-1": {"internal/appauth.TestCapabilityNeedsEndpointAndAudience"},
	"CAP-2": {
		"internal/appauth.TestDuplicateAcrossEntriesRefused",
		"internal/appauth.TestDuplicateKeyThumbprintRefused",
	},
	"CAP-3":  {"internal/appauth.TestCapabilityGatesObjectTyps"},
	"CAP-4":  {"internal/runsignals.TestRunSignalOutbox/TestNoSignalsWithoutCapability"},
	"CAP-5":  {"internal/agent.TestHoldRefusedWithoutSignalsAndLanding"},
	"CAP-6":  {"internal/agent.TestApprovalUnavailableWhenWaitZero"},
	"CAP-7":  {"internal/apigw.TestCapabilityOffNoCallback"},
	"CAP-8":  {"internal/agent.TestCapabilityOnOnlyNewThreads"},
	"CAP-10": {"internal/appauth.TestEndpointChangeSuspends"},
	"CAP-12": {"internal/appauth.TestEndpointOriginMustMatchIss"},
	"HIS-1": {
		"internal/apigw.TestMessagesClaimRequired",
		"internal/apigw.TestTwoAppsEndToEnd",
	},
	"HIS-2": {"internal/apigw.TestMessagesDigestSingleNewMessage"},
	"HIS-3": {"internal/apigw.TestMessagesDigestMismatch"},
	"HIS-4": {"internal/appauth.TestMessagesVectors"},
	"HIS-5": {"internal/apigw.TestContinuationSignsEmptyList"},
	"HIS-6": {"internal/appauth.TestMessagesTokenWithin2KiB"},
	"HIS-7": {
		"internal/apigw.TestMessagesLabelledAtCeiling",
		"internal/apigw.TestMessagesLabelAboveCeilingRefused",
		"internal/apigw.TestMessagesUnknownLevelRefused",
		"internal/apigw.TestCallerSentHistoryLabelledAtCeiling",
	},
	"HIS-8": {"internal/appauth.TestHistoryClaimRefusedAsUnknown"},
	"HIS-9": {
		"internal/apigw.TestSendMessageRequestShape",
		"internal/apigw.TestContinuationWithOutputGrant",
	},
	"HIS-10": {
		"internal/apigw.TestOutputGrantWithoutClaimRefused",
		"internal/apigw.TestOutputsClaimWithoutGrantRefused",
		"internal/apigw.TestOutputGrantRefusedWithFiles",
		"internal/apigw.TestEmptyDigestMemberRefused",
		"internal/apigw.TestGrantedExportLands",
		"internal/appauth.TestOutputsVector",
	},
	"TEL-1": {"internal/telemetry.TestAppLabelIsRegistryNameOnly"},
	"JRN-1": {"internal/cmdjournal.TestOffboardTenantLeavesNothingReadable"},
	"JRN-2": {"internal/cmdjournal.TestEraseSubjectErasesOnlyThatPerson"},
	"JRN-3": {"internal/cmdjournal.TestJournalHoldsOnlyEnvelopes"},
	"JRN-4": {"internal/cmdjournal.TestJournalRetention31Days"},
	"JRN-5": {"internal/cmdjournal.TestRestoreReplaysJournalFirst"},
}

var migrationPending = map[string]string{
	"CAP-9":  "held-run continuation expiry is R3",
	"CAP-11": "erasure and disconnect after connections is R3/R5",
}

// TestMigrationRuntimeCovered proves every one-protocol migration conformance
// case is either carried by a named Go test or is an R3/R5-only stub. It also
// proves NAM-1 is gone from the list (it was removed by migration Task 1).
func TestMigrationRuntimeCovered(t *testing.T) {
	t.Parallel()

	tests, err := conformance.Load(testsPath)
	if err != nil {
		t.Fatalf("Load(%q): %v", testsPath, err)
	}
	runtimeCases := make(map[string]conformance.Test, len(tests))
	for _, tc := range tests {
		if tc.ID == "NAM-1" {
			t.Errorf("NAM-1 is in tests.yaml; it was removed and must not return")
		}
		if !isMigrationID(tc.ID) {
			continue
		}
		if tc.Side != "runtime" && tc.Side != "both" {
			continue
		}
		runtimeCases[tc.ID] = tc
	}

	for id, runners := range migrationCovered {
		if _, ok := runtimeCases[id]; !ok {
			t.Errorf("migrationCovered names %s, which is not a runtime/both migration case", id)
			continue
		}
		if reason, pending := migrationPending[id]; pending {
			t.Errorf("%s is both covered and pending (%s)", id, reason)
		}
		for _, runner := range runners {
			requireGoTest(t, id, runner)
		}
	}
	for id := range migrationPending {
		tc, ok := runtimeCases[id]
		if !ok {
			t.Errorf("migrationPending names %s, which is not a runtime/both migration case", id)
			continue
		}
		if tc.Status != "stub" {
			t.Errorf("%s: pending status = %q, want stub", id, tc.Status)
		}
	}
	for id, tc := range runtimeCases {
		if _, ok := migrationCovered[id]; ok {
			continue
		}
		if _, ok := migrationPending[id]; ok {
			continue
		}
		t.Errorf("%s has neither a migrationCovered nor a migrationPending entry (status %q)", id, tc.Status)
	}
}

// isMigrationID reports whether id belongs to one of the one-protocol migration
// conformance groups.
func isMigrationID(id string) bool {
	for _, prefix := range []string{"CAP-", "HIS-", "TEL-", "JRN-", "CUT-"} {
		if strings.HasPrefix(id, prefix) {
			return true
		}
	}
	return false
}
