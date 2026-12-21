package agent

import (
	"context"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

// ThreadGateServiceName is the public gate in front of the Thread and
// ThreadIndex handlers that change state.
const ThreadGateServiceName = "ThreadGate"

// The audiences of a caller token for the gate's handlers.
var (
	ThreadGateSendAudience         = callerauth.Audience(ThreadGateServiceName, "Send")
	ThreadGateEndAudience          = callerauth.Audience(ThreadGateServiceName, "End")
	ThreadGateCreateThreadAudience = callerauth.Audience(ThreadGateServiceName, "CreateThread")
	ThreadGatePutSettingsAudience  = callerauth.Audience(ThreadGateServiceName, "PutSettings")
	ThreadGateClaimAudience        = callerauth.Audience(ThreadGateServiceName, "Claim")
	// The reads (R3 Task 16g): public means signed, reads included.
	ThreadGateCapabilitiesAudience = callerauth.Audience(ThreadGateServiceName, "Capabilities")
	ThreadGateSettingsAudience     = callerauth.Audience(ThreadGateServiceName, "Settings")
	ThreadGateOwnerAudience        = callerauth.Audience(ThreadGateServiceName, "Owner")
)

// GateThreadInput names the Thread object a gate read targets; the caller
// token's key claim is ThreadKey.
type GateThreadInput struct {
	ThreadKey string `json:"thread_key"`
}

// CallerKey is the target Thread object (restatex.CallerKeyed).
func (in GateThreadInput) CallerKey() string { return in.ThreadKey }

// GateOwnerInput names the ThreadIndex object (the internal thread id) whose
// owner the gate reads; the caller token's key claim is ThreadID.
type GateOwnerInput struct {
	ThreadID string `json:"thread_id"`
}

// CallerKey is the target ThreadIndex object (restatex.CallerKeyed).
func (in GateOwnerInput) CallerKey() string { return in.ThreadID }

// GateSendInput is one Thread/Send a caller outside Restate asks for: the
// Thread object key it targets and the turn. The caller token's key claim is
// ThreadKey.
type GateSendInput struct {
	ThreadKey string    `json:"thread_key"`
	Send      SendInput `json:"send"`
}

// CallerKey is the key the caller token names: the target Thread object
// (restatex.CallerKeyed).
func (in GateSendInput) CallerKey() string { return in.ThreadKey }

// GateEndInput is one Thread/End: the Thread object key it targets, which is
// also the caller token's key claim.
type GateEndInput struct {
	ThreadKey string `json:"thread_key"`
}

// CallerKey is the target Thread object (restatex.CallerKeyed).
func (in GateEndInput) CallerKey() string { return in.ThreadKey }

// GateCreateThreadInput is one Thread/CreateThread: the Thread object key and
// the verified first settings document with its capability snapshot.
type GateCreateThreadInput struct {
	ThreadKey string            `json:"thread_key"`
	Create    CreateThreadInput `json:"create"`
}

// CallerKey is the target Thread object (restatex.CallerKeyed).
func (in GateCreateThreadInput) CallerKey() string { return in.ThreadKey }

// GatePutSettingsInput is one Thread/PutSettings: the Thread object key and
// the verified settings document.
type GatePutSettingsInput struct {
	ThreadKey string           `json:"thread_key"`
	Settings  appauth.Settings `json:"settings"`
}

// CallerKey is the target Thread object (restatex.CallerKeyed).
func (in GatePutSettingsInput) CallerKey() string { return in.ThreadKey }

// GateClaimInput is one ThreadIndex/Claim: the internal thread id (the
// ThreadIndex object key, and the caller token's key claim) and the owner to
// bind it to.
type GateClaimInput struct {
	ThreadID string      `json:"thread_id"`
	Owner    ThreadOwner `json:"owner"`
}

// CallerKey is the target ThreadIndex object (restatex.CallerKeyed).
func (in GateClaimInput) CallerKey() string { return in.ThreadID }

// ThreadGate is the public, unkeyed ThreadGate service: how the gateway
// starts a turn, ends a thread, creates a thread, updates its settings and
// claims an internal thread id. Each of those Thread and ThreadIndex handlers
// trusts the tenant, identity and grants its input names, so each is
// ingress-private and reached from outside Restate only through this gate,
// with a signed caller listed for the gate's handler.
//
// Verification happens at admission: the gate is unkeyed, so it never waits on
// an object lock, and a genuine token is checked within its 60 s life even
// when the Thread object is busy. The forwarded call then waits on the lock as
// long as it must.
type ThreadGate struct {
	// Callers verifies the signed caller. Nil refuses every call (fail
	// closed).
	Callers *callerauth.Verifier
}

// ServiceName pins the registered service name.
func (g *ThreadGate) ServiceName() string { return ThreadGateServiceName }

// Send requires a signed caller listed for ThreadGate/Send whose token names
// in.ThreadKey, then forwards the turn to the private Thread/Send.
func (g *ThreadGate) Send(ctx restate.Context, in GateSendInput) (SendOutput, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateSendAudience, in.ThreadKey); err != nil {
		return SendOutput{}, err
	}
	if _, _, err := parseThreadKey(in.ThreadKey); err != nil {
		return SendOutput{}, err
	}
	return restate.Object[SendOutput](ctx, "Thread", in.ThreadKey, "Send").Request(in.Send)
}

// End requires a signed caller listed for ThreadGate/End whose token names
// in.ThreadKey, then forwards to the private Thread/End.
func (g *ThreadGate) End(ctx restate.Context, in GateEndInput) error {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateEndAudience, in.ThreadKey); err != nil {
		return err
	}
	if _, _, err := parseThreadKey(in.ThreadKey); err != nil {
		return err
	}
	_, err := restate.Object[restate.Void](ctx, "Thread", in.ThreadKey, "End").Request(restate.Void{})
	return err
}

// CreateThread requires a signed caller listed for ThreadGate/CreateThread
// whose token names in.ThreadKey, then forwards to the private
// Thread/CreateThread.
func (g *ThreadGate) CreateThread(ctx restate.Context, in GateCreateThreadInput) (PutResult, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateCreateThreadAudience, in.ThreadKey); err != nil {
		return PutResult{}, err
	}
	if _, _, err := parseThreadKey(in.ThreadKey); err != nil {
		return PutResult{}, err
	}
	return restate.Object[PutResult](ctx, "Thread", in.ThreadKey, "CreateThread").Request(in.Create)
}

// PutSettings requires a signed caller listed for ThreadGate/PutSettings
// whose token names in.ThreadKey, then forwards to the private
// Thread/PutSettings.
func (g *ThreadGate) PutSettings(ctx restate.Context, in GatePutSettingsInput) (PutResult, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGatePutSettingsAudience, in.ThreadKey); err != nil {
		return PutResult{}, err
	}
	if _, _, err := parseThreadKey(in.ThreadKey); err != nil {
		return PutResult{}, err
	}
	return restate.Object[PutResult](ctx, "Thread", in.ThreadKey, "PutSettings").Request(in.Settings)
}

// Claim requires a signed caller listed for ThreadGate/Claim whose token
// names in.ThreadID, then forwards to the private ThreadIndex/Claim.
func (g *ThreadGate) Claim(ctx restate.Context, in GateClaimInput) (ThreadOwner, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateClaimAudience, in.ThreadID); err != nil {
		return ThreadOwner{}, err
	}
	if !natsx.ValidID(in.ThreadID) {
		return ThreadOwner{}, restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	}
	return restate.Object[ThreadOwner](ctx, "ThreadIndex", in.ThreadID, "Claim").Request(in.Owner)
}

// Capabilities requires a signed caller listed for ThreadGate/Capabilities
// whose token names in.ThreadKey, then reads the private
// Thread/Capabilities.
func (g *ThreadGate) Capabilities(ctx restate.Context, in GateThreadInput) (map[appauth.Capability]appauth.Endpoint, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateCapabilitiesAudience, in.ThreadKey); err != nil {
		return nil, err
	}
	if _, _, err := parseThreadKey(in.ThreadKey); err != nil {
		return nil, err
	}
	return restate.Object[map[appauth.Capability]appauth.Endpoint](ctx, "Thread", in.ThreadKey, "Capabilities").Request(restate.Void{})
}

// Settings requires a signed caller listed for ThreadGate/Settings whose
// token names in.ThreadKey, then reads the private Thread/Settings.
func (g *ThreadGate) Settings(ctx restate.Context, in GateThreadInput) (appauth.Settings, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateSettingsAudience, in.ThreadKey); err != nil {
		return appauth.Settings{}, err
	}
	if _, _, err := parseThreadKey(in.ThreadKey); err != nil {
		return appauth.Settings{}, err
	}
	return restate.Object[appauth.Settings](ctx, "Thread", in.ThreadKey, "Settings").Request(restate.Void{})
}

// Owner requires a signed caller listed for ThreadGate/Owner whose token
// names in.ThreadID, then reads the private ThreadIndex/Owner.
func (g *ThreadGate) Owner(ctx restate.Context, in GateOwnerInput) (ThreadOwner, error) {
	if err := callerauth.Require(ctx, g.Callers, ThreadGateOwnerAudience, in.ThreadID); err != nil {
		return ThreadOwner{}, err
	}
	if !natsx.ValidID(in.ThreadID) {
		return ThreadOwner{}, restate.TerminalErrorf("thread id: %v", natsx.ErrInvalidID)
	}
	return restate.Object[ThreadOwner](ctx, "ThreadIndex", in.ThreadID, "Owner").Request(restate.Void{})
}

// GateCaller is the ingress call a process outside Restate makes; the
// restatex.Ingress signs it with the process's caller key.
type GateCaller interface {
	Call(ctx context.Context, service, key, handler string, in, out any) error
}

// CallThreadSend asks ThreadGate/Send to start a turn on the Thread
// threadKey.
func CallThreadSend(ctx context.Context, c GateCaller, threadKey string, in SendInput, out *SendOutput) error {
	return c.Call(ctx, ThreadGateServiceName, "", "Send", GateSendInput{ThreadKey: threadKey, Send: in}, out)
}

// CallThreadEnd asks ThreadGate/End to end the Thread threadKey.
func CallThreadEnd(ctx context.Context, c GateCaller, threadKey string) error {
	return c.Call(ctx, ThreadGateServiceName, "", "End", GateEndInput{ThreadKey: threadKey}, nil)
}

// CallCreateThread asks ThreadGate/CreateThread to create the Thread
// threadKey.
func CallCreateThread(ctx context.Context, c GateCaller, threadKey string, in CreateThreadInput, out *PutResult) error {
	return c.Call(ctx, ThreadGateServiceName, "", "CreateThread", GateCreateThreadInput{ThreadKey: threadKey, Create: in}, out)
}

// CallPutSettings asks ThreadGate/PutSettings to store settings on the Thread
// threadKey.
func CallPutSettings(ctx context.Context, c GateCaller, threadKey string, s appauth.Settings, out *PutResult) error {
	return c.Call(ctx, ThreadGateServiceName, "", "PutSettings", GatePutSettingsInput{ThreadKey: threadKey, Settings: s}, out)
}

// CallClaim asks ThreadGate/Claim to bind the internal thread id threadID to
// owner.
func CallClaim(ctx context.Context, c GateCaller, threadID string, owner ThreadOwner, out *ThreadOwner) error {
	return c.Call(ctx, ThreadGateServiceName, "", "Claim", GateClaimInput{ThreadID: threadID, Owner: owner}, out)
}

// CallCapabilities reads the capability snapshot of the Thread threadKey
// through ThreadGate/Capabilities.
func CallCapabilities(ctx context.Context, c GateCaller, threadKey string, out *map[appauth.Capability]appauth.Endpoint) error {
	return c.Call(ctx, ThreadGateServiceName, "", "Capabilities", GateThreadInput{ThreadKey: threadKey}, out)
}

// CallSettings reads the settings of the Thread threadKey through
// ThreadGate/Settings.
func CallSettings(ctx context.Context, c GateCaller, threadKey string, out *appauth.Settings) error {
	return c.Call(ctx, ThreadGateServiceName, "", "Settings", GateThreadInput{ThreadKey: threadKey}, out)
}

// CallOwner reads the owner bound to the internal thread id threadID through
// ThreadGate/Owner.
func CallOwner(ctx context.Context, c GateCaller, threadID string, out *ThreadOwner) error {
	return c.Call(ctx, ThreadGateServiceName, "", "Owner", GateOwnerInput{ThreadID: threadID}, out)
}
