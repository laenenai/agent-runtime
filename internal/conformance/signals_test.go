package conformance_test

import (
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/internal/conformance"
)

// signalsCovered maps the runtime and both-side R3 conformance cases of run
// signals and event durability (§17, addendum W-1, change P-1) and AUD-5 to
// the Go tests that prove the runtime's side. App-side cases (SIG-9, SIG-16,
// SIG-21, SIG-28, SIG-30, SIG-31, SIG-33) are the app's and are not listed.
var signalsCovered = map[string][]string{
	"SIG-1": {
		"internal/runsignals.TestRunSignalOutbox/TestSignalDeliveredOnce",
		"internal/runsignals.TestRunSignalOutbox/TestSignalAppDownThenUp",
		"internal/runsignals.TestApprovalRequestedSignalShape",
		"internal/agent.TestSignalBeforeSendMessageResponse",
	},
	"SIG-2": {
		"internal/runsignals.TestRunSignalOutbox/TestSignalAppDownThenUp",
		"internal/runsignals.TestRunSignalOutbox/TestSignalOrderPerRun",
		"internal/runsignals.TestRunSignalOutbox/TestSignalStaleEndsDelivery",
	},
	"SIG-3": {
		"internal/agent.TestSignalCrashBetweenEventAndEnqueue",
		"internal/runsignals.TestRunSignalOutbox/TestHeldTransitionCrashAfterCAS",
	},
	"SIG-4": {
		"internal/runsignals.TestRunSignalOutbox/TestSignalExpiredDroppedWithAudit",
		"internal/runsignals.TestRunSignalOutbox/TestCutoffReReadEachAttempt",
	},
	"SIG-5": {
		"internal/apigw.TestGetRunStatus",
		"internal/apigw.TestGetRunStatusRequiresIssuerCert",
		"internal/apigw.TestGetRunStatusForeignIdenticalToAbsent",
	},
	"SIG-6": {"internal/runsignals.TestRunSignalOutbox/TestSignalHeldResolvedDeliveredLate"},
	"SIG-7": {
		"internal/runsignals.TestRunSignalOutbox/TestHeldTransitionsEmitResolved",
		"internal/agent.TestCancelledHeldRunEmitsRunStopped",
		"internal/agent.TestHeldExpiredAtHeldUntil",
	},
	"SIG-8": {"internal/runsignals.TestRunSignalOutbox/TestSignalOneInFlight"},
	"SIG-10": {
		"internal/agent.TestSignalBeforeSendMessageResponse",
		"internal/runsignals.TestRunSignalOutbox/TestSignalCarriesMJTIAndSeq",
	},
	"SIG-11": {"internal/runsignals.TestRunSignalOutbox/TestSignalActionHashOverSentTool"},
	"SIG-12": {"internal/runsignals.TestRunSignalOutbox/TestSignalArgumentsCanary"},
	"SIG-14": {
		"internal/agent.TestCancelledRunEmitsRunStopped",
		"internal/agent.TestCancelledHeldRunEmitsRunStopped",
	},
	"SIG-15": {"internal/runsignals.TestRunSignalOutbox/TestHeldTransitionCrashAfterCAS"},
	"SIG-17": {"internal/agent.TestRunningRunCancelledWhileWaiting"},
	"SIG-18": {"internal/runsignals.TestRunSignalOutbox/TestTransitionNotBlockedByDelivery"},
	"SIG-19": {"internal/agent.TestHoldSignalNeverAfterCancel"},
	"SIG-20": {
		"internal/agent.TestRunSeesCancelBeforeHandlerTransition",
		"internal/agent.TestRunningRunCancelledWhileWaiting",
	},
	"SIG-22": {
		"internal/runsignals.TestRunSignalOutbox/TestOneDeliverChain",
		"internal/runsignals.TestRunSignalOutbox/TestStaleAckIgnored",
		"internal/runsignals.TestRunSignalOutbox/TestCutoffReReadEachAttempt",
	},
	"SIG-23": {
		"internal/runsignals.TestRunSignalOutbox/TestNoSignalsWithoutCapability",
		"internal/apigw.TestGetRunStatus",
	},
	"SIG-24": {"internal/agent.TestEndThreadEmitsThreadEnded"},
	"SIG-25": {"internal/runsignals.TestRunSignalOutbox/TestSignalsSuspendedPauseThenResume"},
	"SIG-26": {"internal/appauth.TestCheckArgumentsSize"},
	"SIG-27": {"internal/appauth.TestActionHashVectors"},
	"SIG-29": {
		"internal/runsignals.TestApprovalRequestedSignalShape",
		"internal/agent.TestPhraseFallsBackWhenTargetIsNotASCII",
	},
	"SIG-32": {"internal/appauth.TestSignalCallTokenClaims"},
	"SIG-34": {
		"internal/agent.TestAppThreadStopEndsPolicy",
		"internal/agent.TestAppToolStopEndsPolicy",
		"internal/agent.TestCancelledRunEmitsRunStopped",
	},
	"SIG-35": {
		"internal/agent.TestCancelRunRPCEmitsStoppedByOperator",
		"internal/agent.TestPromiseCancelAfterDecisionReadStopsTool/CancelRun_RPC",
	},
	"WAT-1":  {"internal/natsx.TestRunEventsRetention8Days"},
	"WAT-2":  {"internal/apigw.TestWatchRunEventsExpired"},
	"WAT-10": {"internal/apigw.TestWatchStreamClosesAtRunEnd"},
	"AUD-5":  {"internal/appauth.TestScopeActTable"},
}

// TestSignalsRuntimeCovered proves every runtime or both-side R3 case of the
// run-signal and retention groups (SIG, WAT-1, WAT-2, WAT-10) and AUD-5 is
// carried by a named Go test.
func TestSignalsRuntimeCovered(t *testing.T) {
	t.Parallel()
	tests, err := conformance.Load(testsPath)
	if err != nil {
		t.Fatalf("Load(%q): %v", testsPath, err)
	}
	inScope := map[string]conformance.Test{}
	for _, tc := range tests {
		if tc.Phase != "R3" || (tc.Side != "runtime" && tc.Side != "both") {
			continue
		}
		switch {
		case strings.HasPrefix(tc.ID, "SIG-"), tc.ID == "WAT-1", tc.ID == "WAT-2", tc.ID == "WAT-10", tc.ID == "AUD-5":
			inScope[tc.ID] = tc
		}
	}
	for id, runners := range signalsCovered {
		if _, ok := inScope[id]; !ok {
			t.Errorf("signalsCovered names %s, which is not a runtime/both R3 case of the group", id)
			continue
		}
		for _, runner := range runners {
			requireGoTest(t, id, runner)
		}
	}
	for id := range inScope {
		if _, ok := signalsCovered[id]; !ok {
			t.Errorf("%s has no covering Go test", id)
		}
	}
}
