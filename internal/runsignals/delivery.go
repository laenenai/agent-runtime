package runsignals

import (
	"context"
	"errors"
	"time"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/toolauth"
)

// DeliveryServiceName pins the registered delivery service name.
const DeliveryServiceName = "RunSignalDelivery"

// signalWindow is the 24 h the app accepts a run.signal token past
// max(max life, held_until) (§2.9, W1-1).
const signalWindow = 24 * time.Hour

// SignalWindow is the 24 h past max(max end, held_until) a run's signals stay
// deliverable: the end of the signal cutoff (§2.9).
const SignalWindow = signalWindow

// readTimeout bounds the run-record and registry reads of one attempt.
const readTimeout = 2 * time.Second

// IssuerSource reads an issuer's entry authoritatively (Registry.Current).
type IssuerSource interface {
	Current(ctx context.Context, iss string) (appauth.Issuer, error)
}

// Delivery is the plain Restate service "RunSignalDelivery". Its Attempt
// handler sends one signal once, outside the object's lock: it reads the head
// through the object's shared handler, re-reads the run record and the issuer
// on every attempt, sends ReportRunSignal with a 3 s timeout and reports the
// answer through the object's Ack, Fail or Drop.
type Delivery struct {
	Records      *runrecord.Store
	Issuers      IssuerSource
	Signer       *toolauth.Signer
	DeploymentID string
	Sealer       *Sealer
	// Client sends the request; nil uses HTTPClient.
	Client Client
	// Now is the clock the cutoff is checked against; nil is time.Now.
	Now func() time.Time
}

// ServiceName pins the registered service name.
func (d *Delivery) ServiceName() string { return DeliveryServiceName }

// The decisions one attempt can take before any call.
const (
	decideSend          = "send"
	decidePause         = "pause"
	decideDropExpired   = "drop_expired"
	decideCapabilityOff = "capability_off"
	decideCutoffUnknown = "cutoff_unknown"
)

type attemptDecision struct {
	Action   string           `json:"action"`
	Endpoint appauth.Endpoint `json:"endpoint"`
}

type attemptResult struct {
	Result string `json:"result,omitempty"`
	Failed bool   `json:"failed,omitempty"`
}

// Attempt makes one delivery attempt for the chain in.ChainID. An attempt of a
// chain that is no longer current returns at once.
func (d *Delivery) Attempt(ctx restate.Context, in AttemptInput) error {
	key, err := ObjectKey(in.TK, in.Run)
	if err != nil {
		return err
	}
	head, err := restate.Object[Head](ctx, "RunSignals", key, "Head").Request(restate.Void{})
	if err != nil {
		return err
	}
	if !head.Present || head.ChainID != in.ChainID || in.ChainID == "" {
		return nil
	}
	binding := head.Binding
	sig := head.Signal

	decision, err := restate.Run(ctx, func(rc restate.RunContext) (attemptDecision, error) {
		return d.decide(rc, in, binding), nil
	})
	if err != nil {
		return err
	}
	switch decision.Action {
	case decideDropExpired, decideCapabilityOff:
		reason := DropExpired
		if decision.Action == decideCapabilityOff {
			reason = DropCapabilityOff
		}
		_, err := restate.Object[restate.Void](ctx, "RunSignals", key, "Drop").Request(DropInput{
			ChainID: in.ChainID, SignalID: sig.ID, Attempt: head.Attempt, Reason: reason,
		})
		return err
	case decidePause, decideCutoffUnknown:
		_, err := restate.Object[restate.Void](ctx, "RunSignals", key, "Fail").Request(FailInput{
			ChainID: in.ChainID, SignalID: sig.ID, Attempt: head.Attempt, Paused: true,
			CutoffUnknown: decision.Action == decideCutoffUnknown,
		})
		return err
	}

	res, err := restate.Run(ctx, func(rc restate.RunContext) (attemptResult, error) {
		result, err := d.send(rc, in, binding, sig, decision.Endpoint)
		if err != nil {
			return attemptResult{Failed: true}, nil
		}
		return attemptResult{Result: result}, nil
	})
	if err != nil {
		return err
	}
	if res.Failed {
		_, err := restate.Object[restate.Void](ctx, "RunSignals", key, "Fail").Request(FailInput{
			ChainID: in.ChainID, SignalID: sig.ID, Attempt: head.Attempt,
		})
		return err
	}
	_, err = restate.Object[restate.Void](ctx, "RunSignals", key, "Ack").Request(AckInput{
		ChainID: in.ChainID, SignalID: sig.ID, Attempt: head.Attempt, Result: res.Result,
	})
	if err == nil && afterAckForTest != nil {
		afterAckForTest(in.Run)
	}
	return err
}

// afterAckForTest runs after an attempt's Ack returned, while the attempt's
// invocation is still open. It exists only in the test binary so a test can
// enqueue exactly when an Ack has popped the last signal.
var afterAckForTest func(run string)

// decide re-reads the run record and the issuer for this attempt (§17): past
// the cutoff the signal is dropped; a removed signals capability drops it; a
// suspended capability or an unreadable store pauses it with no call.
func (d *Delivery) decide(ctx context.Context, in AttemptInput, b *Binding) attemptDecision {
	if b == nil || !b.HasSignals() {
		return attemptDecision{Action: decideCapabilityOff}
	}
	now := time.Now()
	if d.Now != nil {
		now = d.Now()
	}
	maxEnd, heldUntil := b.MaxEnd, int64(0)
	if d.Records != nil {
		rctx, cancel := context.WithTimeout(ctx, readTimeout)
		rec, err := d.Records.Get(rctx, in.TK, in.Run)
		cancel()
		switch {
		case err == nil:
			if rec.MaxEnd > 0 {
				maxEnd = rec.MaxEnd
			}
			heldUntil = rec.HeldUntil
		case errors.Is(err, runrecord.ErrNotFound):
			// An aged-out record: the binding's maximum end still bounds it.
		default:
			return attemptDecision{Action: decidePause}
		}
	}
	if max(maxEnd, heldUntil) <= 0 {
		// Neither the record nor the binding knows the run's maximum end:
		// the cutoff is unknown, not 1970. Never drop on it; pause, retry
		// later and count it.
		return attemptDecision{Action: decideCutoffUnknown}
	}
	cutoff := time.Unix(max(maxEnd, heldUntil), 0).Add(signalWindow)
	if now.After(cutoff) {
		return attemptDecision{Action: decideDropExpired}
	}
	if d.Issuers == nil {
		return attemptDecision{Action: decidePause}
	}
	ictx, cancel := context.WithTimeout(ctx, readTimeout)
	issuer, err := d.Issuers.Current(ictx, b.Iss)
	cancel()
	if err != nil {
		if errors.Is(err, appauth.ErrRemoved) {
			return attemptDecision{Action: decideCapabilityOff}
		}
		return attemptDecision{Action: decidePause}
	}
	endpoint, status := appauth.EffectiveCapability(
		map[appauth.Capability]appauth.Endpoint{appauth.CapSignals: b.Signals}, issuer, appauth.CapSignals)
	switch status {
	case appauth.CapabilityActive:
		return attemptDecision{Action: decideSend, Endpoint: endpoint}
	case appauth.CapabilitySuspended:
		return attemptDecision{Action: decidePause}
	default:
		return attemptDecision{Action: decideCapabilityOff}
	}
}

// send opens the sealed body, mints a fresh call token bound to this signal
// (sig, sseq) and sends it once. Neither the body nor the token leaves this
// step: only the answer is journaled.
func (d *Delivery) send(ctx context.Context, in AttemptInput, b *Binding, sig Queued, endpoint appauth.Endpoint) (string, error) {
	if d.Signer == nil {
		return "", errors.New("run signals: no call-token signer is configured")
	}
	req, err := d.Sealer.open(ctx, in.TK, b.AT, in.Run, sig.ID, sig.Sealed)
	if err != nil {
		return "", err
	}
	req.SignalId = sig.ID
	req.RunId = in.Run
	req.Mjti = b.MJTI
	req.Seq = sig.Seq
	now := time.Now()
	token, err := appauth.MintSignalCall(d.Signer, d.DeploymentID, appauth.RunBinding{
		App:    appKey(b.Iss),
		Sub:    b.Sub,
		Tenant: b.Tenant,
		Thread: b.Thread,
		Space:  b.Space,
		MJTI:   b.MJTI,
		Agent:  b.Agent,
		Grant:  b.Grant,
	}, endpoint.Audience, sig.ID, sig.Seq, now)
	if err != nil {
		return "", err
	}
	client := d.Client
	if client == nil {
		client = HTTPClient{}
	}
	return client.ReportRunSignal(ctx, endpoint.URL, token, req)
}

// appKey is the call token's app claim: the issuer's ap_ key (§2.5).
func appKey(iss string) string { return tenancy.IssuerKeyFor(iss).String() }
