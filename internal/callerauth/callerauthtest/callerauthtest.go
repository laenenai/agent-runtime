// Package callerauthtest gives tests fixed caller keys and a registry that
// trusts them, as production's: apigw may call RunSignalsGate/Transition,
// AppControl/Cancel, AppControl/EndThread, every ThreadGate handler,
// RunGate/Cancel and ApprovalDeliveryGate/Deliver; runtime-internal may call
// RunSignalsGate/Transition and QueueState, SandboxGate/StopCommand,
// RunGate/Cancel and RunGate/Abandon; bridge may call
// SandboxGate/DeliverResult and SandboxGate/GetAssignment. The keys are generated once per test binary and
// never leave it.
package callerauthtest

import (
	"sync"

	"github.com/laenenai/agent-runtime/internal/callerauth"
)

// The audiences of the handlers that require a signed caller.
var (
	TransitionAudience = callerauth.Audience("RunSignalsGate", "Transition")
	CancelAudience     = callerauth.Audience("AppControl", "Cancel")
	EndThreadAudience  = callerauth.Audience("AppControl", "EndThread")
	// The ThreadGate handlers (R3 Task 16d), spelled out so this package
	// does not import agent.
	ThreadSendAudience         = callerauth.Audience("ThreadGate", "Send")
	ThreadEndAudience          = callerauth.Audience("ThreadGate", "End")
	ThreadCreateThreadAudience = callerauth.Audience("ThreadGate", "CreateThread")
	ThreadPutSettingsAudience  = callerauth.Audience("ThreadGate", "PutSettings")
	ThreadClaimAudience        = callerauth.Audience("ThreadGate", "Claim")
	// The SandboxGate handlers (R3 Task 16c).
	DeliverResultAudience = callerauth.Audience("SandboxGate", "DeliverResult")
	GetAssignmentAudience = callerauth.Audience("SandboxGate", "GetAssignment")
	StopCommandAudience   = callerauth.Audience("SandboxGate", "StopCommand")
	// The gates of R3 Task 16g: public means signed, reads included.
	ThreadCapabilitiesAudience = callerauth.Audience("ThreadGate", "Capabilities")
	ThreadSettingsAudience     = callerauth.Audience("ThreadGate", "Settings")
	ThreadOwnerAudience        = callerauth.Audience("ThreadGate", "Owner")
	RunCancelAudience          = callerauth.Audience("RunGate", "Cancel")
	RunAbandonAudience         = callerauth.Audience("RunGate", "Abandon")
	QueueStateAudience         = callerauth.Audience("RunSignalsGate", "QueueState")
	ApprovalDeliverAudience    = callerauth.Audience("ApprovalDeliveryGate", "Deliver")
)

var (
	once     sync.Once
	signers  map[callerauth.Role]*callerauth.Signer
	registry *callerauth.Registry
	initErr  error
)

func setup() {
	signers = map[callerauth.Role]*callerauth.Signer{}
	for _, role := range callerauth.Roles() {
		s, err := callerauth.NewEphemeralSigner(role, "test-"+string(role))
		if err != nil {
			initErr = err
			return
		}
		signers[role] = s
	}
	registry, initErr = callerauth.RegistryFor(map[callerauth.Role][]string{
		callerauth.RoleAPIGW: {
			TransitionAudience, CancelAudience, EndThreadAudience,
			ThreadSendAudience, ThreadEndAudience, ThreadCreateThreadAudience, ThreadPutSettingsAudience, ThreadClaimAudience,
			ThreadCapabilitiesAudience, ThreadSettingsAudience, ThreadOwnerAudience, RunCancelAudience, ApprovalDeliverAudience,
		},
		callerauth.RoleRuntimeInternal: {TransitionAudience, StopCommandAudience, RunCancelAudience, RunAbandonAudience, QueueStateAudience},
		callerauth.RoleBridge:          {DeliverResultAudience, GetAssignmentAudience},
	}, signers[callerauth.RoleAPIGW], signers[callerauth.RoleRuntimeInternal], signers[callerauth.RoleBridge])
}

// Signer returns the test signer of role. A setup failure returns nil, which
// signs nothing, so a verifying handler refuses.
func Signer(role callerauth.Role) *callerauth.Signer {
	once.Do(setup)
	if initErr != nil {
		return nil
	}
	return signers[role]
}

// Registry returns the test registry.
func Registry() *callerauth.Registry {
	once.Do(setup)
	return registry
}

// Verifier returns a verifier over the test registry with its own in-memory
// replay store.
func Verifier() *callerauth.Verifier {
	return &callerauth.Verifier{Registry: Registry(), Replay: callerauth.NewMemoryReplay()}
}
