// Package runsignals is the run's outbox object. In this task it holds the
// exclusive Transition handler, the single writer of approval records (W3-2):
// creation none -> pending, the run's pending -> held|expired, Approve's
// pending -> decided, and later the cancel, continuation and sweeper
// transitions all go through it.
//
// The object is keyed "<tenant key>/<run>". No raw tenant, thread, run or
// approval id is put in an error or log line.
package runsignals

import (
	"errors"
	"net/http"
	"strings"

	restate "github.com/restatedev/sdk-go"
	"google.golang.org/protobuf/proto"

	"github.com/laenenai/agent-runtime/internal/approvalstate"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// StateNone is the From value of an approval record's first transition.
const StateNone = "none"

// Signal is one outbound run signal. Task 11 adds and delivers the signal
// kinds; the type is here because Transition carries the signals of its state
// change in the same handler.
type Signal struct {
	ID      string        `json:"id,omitempty"`
	MJTI    string        `json:"mjti,omitempty"`
	Kind    string        `json:"kind,omitempty"`
	Payload proto.Message `json:"-"`
}

// TransitionInput is the exclusive handler's input. ApprovalKey names the
// approval record this transition changes; From and To are its states. When
// From is StateNone the record is created pending. Decision and Approver are
// the fields Approve stores; Author makes a replayed transition idempotent.
type TransitionInput struct {
	ApprovalKey  string   `json:"approval_key"`
	From         string   `json:"from"`
	To           string   `json:"to"`
	Author       string   `json:"author"`
	Decision     string   `json:"decision,omitempty"`
	Approver     string   `json:"approver,omitempty"`
	Confirmation string   `json:"confirmation,omitempty"`
	Outcome      string   `json:"outcome,omitempty"`
	ActionHash   string   `json:"action_hash,omitempty"`
	Signals      []Signal `json:"signals,omitempty"`
}

// TransitionResult reports whether this call won the state change and the
// record as stored afterwards.
type TransitionResult struct {
	Won     bool                 `json:"won"`
	Current approvalstate.Record `json:"current"`
}

// Object is the virtual object registered as "RunSignals".
type Object struct {
	Approvals *approvalstate.Store
}

// RunSignals is an alias for the virtual object type.
type RunSignals = Object

// ServiceName pins the registered object name.
func (o *Object) ServiceName() string { return "RunSignals" }

// ObjectKey returns the Restate object key "<tenant key>/<run>".
func ObjectKey(tk tenancy.Key, run string) (string, error) {
	if tk.IsZero() {
		return "", restate.TerminalErrorf("run signals: tenant key is invalid")
	}
	if _, err := tenancy.ParseKey(tk.String()); err != nil {
		return "", restate.TerminalErrorf("run signals: tenant key is invalid")
	}
	if !natsx.ValidID(run) {
		return "", restate.TerminalErrorf("run signals: run id is invalid")
	}
	return tk.String() + "/" + run, nil
}

// Transition is the exclusive handler. It creates the pending record when From
// is StateNone, or CASes the record from From to To, treating a record already
// in To by the same Author as won so a replayed call is idempotent. No
// signals are enqueued in this task.
func (o *Object) Transition(ctx restate.ObjectContext, in TransitionInput) (TransitionResult, error) {
	if o.Approvals == nil {
		return TransitionResult{}, restate.TerminalErrorf("run signals: approval store is not configured")
	}
	tk, run, err := parseObjectKey(restate.Key(ctx))
	if err != nil {
		return TransitionResult{}, err
	}
	approvalKey, err := approvalKeyForObject(tk, run, in.ApprovalKey)
	if err != nil {
		return TransitionResult{}, err
	}
	if in.Author == "" {
		return TransitionResult{}, restate.TerminalErrorf("run signals: transition author is required")
	}
	if in.From == "" || in.From == StateNone {
		if in.To != approvalstate.StatePending {
			return TransitionResult{}, restate.TerminalErrorf("run signals: creation must move to pending")
		}
		// TODO(Task 11): move the approval-store KV I/O in this handler inside
		// restate.Run so a crash or retry cannot re-run it outside the journal.
		created, err := o.Approvals.Create(ctx, approvalKey, in.Author, in.ActionHash)
		if err != nil {
			return TransitionResult{}, transportError(err)
		}
		won := created.State == approvalstate.StatePending && created.Author == in.Author
		return TransitionResult{Won: won, Current: created}, nil
	}
	if in.To == "" {
		return TransitionResult{}, restate.TerminalErrorf("run signals: transition target state is required")
	}
	from := approvalstate.Record{State: in.From}
	to := approvalstate.Record{
		State:        in.To,
		Decision:     in.Decision,
		Approver:     in.Approver,
		Confirmation: in.Confirmation,
		Author:       in.Author,
		Outcome:      in.Outcome,
	}
	// TODO(Task 11): move the approval-store KV I/O in this handler inside
	// restate.Run so a crash or retry cannot re-run it outside the journal.
	won, current, err := o.Approvals.Transition(ctx, approvalKey, from, to)
	if err != nil {
		return TransitionResult{}, transportError(err)
	}
	if !won && current.State == in.To && current.Author == in.Author {
		won = true
	}
	return TransitionResult{Won: won, Current: current}, nil
}

// parseObjectKey splits "<tenant key>/<run>" and validates both halves.
func parseObjectKey(key string) (tenancy.Key, string, error) {
	rawKey, run, ok := strings.Cut(key, "/")
	if !ok || strings.Contains(run, "/") {
		return tenancy.Key{}, "", restate.TerminalErrorf("run signals: key must be <tenant key>/<run>")
	}
	tk, err := tenancy.ParseKey(rawKey)
	if err != nil {
		return tenancy.Key{}, "", restate.TerminalErrorf("run signals: tenant key is invalid")
	}
	if !natsx.ValidID(run) {
		return tenancy.Key{}, "", restate.TerminalErrorf("run signals: run id is invalid")
	}
	return tk, run, nil
}

// approvalKeyForObject checks that the approval key belongs to this object's
// tenant key and run.
func approvalKeyForObject(tk tenancy.Key, run, key string) (string, error) {
	if err := approvalstate.ValidateKey(key); err != nil {
		return "", restate.TerminalErrorf("run signals: approval key is invalid")
	}
	prefix := tk.String() + "." + run + "."
	if !strings.HasPrefix(key, prefix) {
		return "", restate.TerminalErrorf("run signals: approval key belongs to another run")
	}
	if !natsx.ValidID(strings.TrimPrefix(key, prefix)) {
		return "", restate.TerminalErrorf("run signals: approval key is invalid")
	}
	return key, nil
}

// transportError turns a store failure into a Restate error without carrying
// identifiers. A missing (or purged) approval record is a permanent conflict,
// not a transient failure, so its ingress status is 4xx and callers such as the
// capability watcher can skip it instead of retrying forever.
func transportError(err error) error {
	if errors.Is(err, approvalstate.ErrNotFound) {
		return restate.ToTerminalError(errors.New("run signals: approval record is not found"), restate.WithErrorCode(http.StatusConflict))
	}
	return restate.ToTerminalError(err)
}
