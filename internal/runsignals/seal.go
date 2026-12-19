package runsignals

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/proto"

	agentsv1 "github.com/laenenai/agent-runtime/gen/go/app/agents/v1"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/runkeys"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// signalRecordType is the first part of a sealed signal body's record address:
// ("runsignal", tenant key, thread, run, signal id).
const signalRecordType = "runsignal"

// sealedBody is a pending signal body at rest (W1-6): a fresh run key sealed
// under the thread's key (§12.7) and the body sealed under that run key. A
// destroyed thread key (shred) makes it unreadable.
type sealedBody struct {
	Key        []byte `json:"key"`
	Ciphertext []byte `json:"ct"`
}

// Sealer seals and opens pending signal bodies with the tenant's key
// hierarchy. A nil Sealer seals nothing; the object then queues nothing.
type Sealer struct {
	JS   jetstream.JetStream
	Keys keyring.KeyManager
}

func (s *Sealer) configured() bool { return s != nil && s.JS != nil && s.Keys != nil }

// seal returns the sealed form of one body. The plaintext is the proto
// encoding of a ReportRunSignalRequest carrying only the body; the id, run,
// mjti and seq are added when the signal is sent.
func (s *Sealer) seal(ctx context.Context, tk tenancy.Key, at, run string, sig Signal) ([]byte, error) {
	if !s.configured() {
		return nil, errors.New("runsignals: sealer is not configured")
	}
	req := &agentsv1.ReportRunSignalRequest{}
	setBody(req, sig.Payload)
	plaintext, err := proto.MarshalOptions{Deterministic: true}.Marshal(req)
	if err != nil {
		return nil, fmt.Errorf("runsignals: encode body: %w", err)
	}
	defer clear(plaintext)
	keys, err := runkeys.Open(ctx, s.JS, s.Keys, tk)
	if err != nil {
		return nil, fmt.Errorf("runsignals: open keys: %w", err)
	}
	dek, sealedKey, err := keys.NewRunKey(ctx, at, run)
	if err != nil {
		return nil, fmt.Errorf("runsignals: run key: %w", err)
	}
	defer dek.Destroy()
	addr, err := seal.NewRecordAddress(signalRecordType, tk.String(), at, run, sig.ID)
	if err != nil {
		return nil, fmt.Errorf("runsignals: body address: %w", err)
	}
	ciphertext, err := seal.EncryptRecord(dek, addr, plaintext, seal.Limits{})
	if err != nil {
		return nil, fmt.Errorf("runsignals: seal body: %w", err)
	}
	return json.Marshal(sealedBody{Key: sealedKey, Ciphertext: ciphertext})
}

// open returns the request a sealed body holds (body only).
func (s *Sealer) open(ctx context.Context, tk tenancy.Key, at, run, signalID string, sealed []byte) (*agentsv1.ReportRunSignalRequest, error) {
	if !s.configured() {
		return nil, errors.New("runsignals: sealer is not configured")
	}
	var sb sealedBody
	if err := json.Unmarshal(sealed, &sb); err != nil {
		return nil, errors.New("runsignals: sealed body is malformed")
	}
	keys, err := runkeys.Open(ctx, s.JS, s.Keys, tk)
	if err != nil {
		return nil, fmt.Errorf("runsignals: open keys: %w", err)
	}
	dek, err := keys.OpenRunKey(ctx, at, run, sb.Key)
	if err != nil {
		return nil, fmt.Errorf("runsignals: open run key: %w", err)
	}
	defer dek.Destroy()
	addr, err := seal.NewRecordAddress(signalRecordType, tk.String(), at, run, signalID)
	if err != nil {
		return nil, fmt.Errorf("runsignals: body address: %w", err)
	}
	plaintext, err := seal.DecryptRecord(dek, addr, sb.Ciphertext, seal.Limits{})
	if err != nil {
		return nil, fmt.Errorf("runsignals: open body: %w", err)
	}
	defer clear(plaintext)
	req := &agentsv1.ReportRunSignalRequest{}
	if err := proto.Unmarshal(plaintext, req); err != nil {
		return nil, errors.New("runsignals: sealed body does not decode")
	}
	return req, nil
}

// setBody puts one body message into the request's oneof.
func setBody(req *agentsv1.ReportRunSignalRequest, body proto.Message) {
	switch b := body.(type) {
	case *agentsv1.ApprovalRequestedSignal:
		req.Body = &agentsv1.ReportRunSignalRequest_ApprovalRequested{ApprovalRequested: b}
	case *agentsv1.ApprovalResolvedSignal:
		req.Body = &agentsv1.ReportRunSignalRequest_ApprovalResolved{ApprovalResolved: b}
	case *agentsv1.RunStoppedSignal:
		req.Body = &agentsv1.ReportRunSignalRequest_RunStopped{RunStopped: b}
	}
}

// SealSignal seals sig's body on the caller's side (the run, which holds the
// keys) and returns the signal carrying only the sealed bytes and its
// transition: the body's plaintext never becomes a Restate invocation input.
// at is the run's internal thread id, the address of its keys.
func (s *Sealer) SealSignal(ctx context.Context, tk tenancy.Key, at, run string, sig Signal) (Signal, error) {
	transition, err := transitionOf(sig)
	if err != nil {
		return Signal{}, err
	}
	if sig.ID != SignalID(run, transition) {
		return Signal{}, errors.New("runsignals: signal id does not match its run and body")
	}
	sealed, err := s.seal(ctx, tk, at, run, sig)
	if err != nil {
		return Signal{}, err
	}
	return Signal{ID: sig.ID, MJTI: sig.MJTI, Kind: sig.Kind, Sealed: sealed, Transition: transition}, nil
}

// Configured reports whether the sealer has its stores.
func (s *Sealer) Configured() bool { return s.configured() }
