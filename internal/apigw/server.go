// Package apigw is the public Connect API of the runtime: one unary call that
// starts a run and one server stream that follows a run's events.
//
// It is a thin translation layer and deliberately holds no state. Every value a
// client sends that becomes a NATS subject, an object-store bucket or key, or a
// Restate key is validated here first — tenant, session and run IDs through
// natsx.ValidID, and a dev file's name reduced to a single path segment — so
// the API is the one place a malformed identifier can enter the system.
//
// Invariant: a caller only ever sees its own tenant's run events. WatchRun
// checks the first replayed event's tenant before sending anything, and returns
// NotFound for a run belonging to someone else.
package apigw

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"

	"connectrpc.com/connect"
	"github.com/nats-io/nats.go/jetstream"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	v1connect "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1/agentruntimev1connect"
	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/events"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/restatex"
	sandboxproto "github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// DefaultMaxDevFileBytes is the total size of dev files one SendMessage accepts
// when Config names none.
const DefaultMaxDevFileBytes int64 = 10 << 20

// maxNameBytes caps one dev file's base name, so an upload key stays a sane
// length for the object store.
const maxNameBytes = 255

// Restate names the gateway addresses. They are the registered service name and
// handler name, not Go identifiers.
const (
	sessionService = "Session"
	sendHandler    = "Send"
	uploadsPrefix  = "uploads/"
)

// SessionSender is the subset of restatex.Ingress the gateway calls. It is an
// interface so a test can answer without a Restate server.
type SessionSender interface {
	Call(ctx context.Context, service, key, handler string, in, out any) error
}

// Config configures the gateway.
type Config struct {
	// DevAuth trusts the X-Tenant and X-User headers. Development only: with
	// it false every call is Unauthenticated. OIDC replaces it in a later stage.
	DevAuth bool
	// MaxDevFileBytes caps the total dev-file content of one request; zero
	// means DefaultMaxDevFileBytes.
	MaxDevFileBytes int64
}

// New builds the HTTP handler for both Connect services.
func New(cfg Config, js jetstream.JetStream, s SessionSender) http.Handler {
	maxBytes := cfg.MaxDevFileBytes
	if maxBytes <= 0 {
		maxBytes = DefaultMaxDevFileBytes
	}
	api := &api{js: js, sender: s, maxDevFileBytes: maxBytes}
	opts := []connect.HandlerOption{
		connect.WithInterceptors(newAuthInterceptor(cfg.DevAuth)),
	}

	mux := http.NewServeMux()
	sessionPath, sessionHandler := v1connect.NewSessionServiceHandler(api, opts...)
	mux.Handle(sessionPath, sessionHandler)
	runPath, runHandler := v1connect.NewRunServiceHandler(api, opts...)
	mux.Handle(runPath, runHandler)
	return mux
}

// api serves both Connect services.
type api struct {
	js              jetstream.JetStream
	sender          SessionSender
	maxDevFileBytes int64
}

// SendMessage stages the request's dev files, then asks the tenant's Session
// object to start a run.
func (a *api) SendMessage(
	ctx context.Context,
	req *connect.Request[v1.SendMessageRequest],
) (*connect.Response[v1.SendMessageResponse], error) {
	c, err := callerFrom(ctx)
	if err != nil {
		return nil, err
	}
	sessionID := req.Msg.GetSessionId()
	if !natsx.ValidID(c.tenant) {
		return nil, invalidArgument("tenant")
	}
	if !natsx.ValidID(sessionID) {
		return nil, invalidArgument("session id")
	}

	files, err := a.stageFiles(ctx, c.tenant, sessionID, req.Msg.GetDevFiles())
	if err != nil {
		return nil, err
	}

	out := agent.SendOutput{}
	err = a.sender.Call(
		ctx,
		sessionService,
		c.tenant+"/"+sessionID,
		sendHandler,
		&agent.SendInput{Message: req.Msg.GetMessage(), Files: files},
		&out,
	)
	if err != nil {
		return nil, senderError(err)
	}
	if !natsx.ValidID(out.RunID) {
		return nil, connect.NewError(connect.CodeInternal, errors.New("session returned an invalid run id"))
	}
	return connect.NewResponse(&v1.SendMessageResponse{RunId: out.RunID}), nil
}

// WatchRun replays a run's events after the requested sequence and follows them
// live. The stream ends after RUN_FINISHED or RUN_ERROR, which events.Replay
// closes the channel on.
func (a *api) WatchRun(
	ctx context.Context,
	req *connect.Request[v1.WatchRunRequest],
	stream *connect.ServerStream[v1.RunEvent],
) error {
	c, err := callerFrom(ctx)
	if err != nil {
		return err
	}
	runID := req.Msg.GetRunId()
	if !natsx.ValidID(runID) {
		return invalidArgument("run id")
	}

	ch, err := events.Replay(ctx, a.js, runID, req.Msg.GetAfterSeq())
	if err != nil {
		if errors.Is(err, natsx.ErrInvalidID) {
			return invalidArgument("run id")
		}
		return connect.NewError(connect.CodeUnavailable, errors.New("subscribe to the run's events"))
	}

	first := true
	for {
		select {
		case <-ctx.Done():
			return nil
		case e, ok := <-ch:
			if !ok {
				return nil
			}
			// The run's owner is decided by its first event: nothing is
			// sent to a caller from another tenant.
			if first {
				first = false
				if e.Tenant != c.tenant {
					return connect.NewError(connect.CodeNotFound, errors.New("run not found"))
				}
			}
			if err := stream.Send(toRunEvent(e)); err != nil {
				return err
			}
		}
	}
}

// stageFiles validates every dev file, then copies it into the tenant's
// workspace bucket under "uploads/<session>/<random>/<base name>".
func (a *api) stageFiles(
	ctx context.Context,
	tenant, sessionID string,
	files []*v1.DevFile,
) ([]sandboxproto.StageFile, error) {
	if len(files) == 0 {
		return nil, nil
	}

	names := make([]string, len(files))
	var total int64
	for i, f := range files {
		total += int64(len(f.GetContent()))
		if total > a.maxDevFileBytes {
			return nil, connect.NewError(
				connect.CodeResourceExhausted,
				fmt.Errorf("dev files exceed %d bytes", a.maxDevFileBytes),
			)
		}
		name, ok := baseName(f.GetName())
		if !ok {
			return nil, connect.NewError(
				connect.CodeInvalidArgument,
				fmt.Errorf("dev file name %q is not a plain file name", f.GetName()),
			)
		}
		names[i] = name
	}

	store, err := natsx.WorkspaceBucket(ctx, a.js, tenant)
	if err != nil {
		return nil, connect.NewError(connect.CodeInternal, errors.New("open the tenant's workspace"))
	}

	staged := make([]sandboxproto.StageFile, 0, len(files))
	for i, f := range files {
		dir, err := randomName()
		if err != nil {
			return nil, connect.NewError(connect.CodeInternal, errors.New("generate an upload path"))
		}
		key := uploadsPrefix + sessionID + "/" + dir + "/" + names[i]
		if _, err := store.PutBytes(ctx, key, f.GetContent()); err != nil {
			return nil, connect.NewError(connect.CodeInternal, errors.New("store an uploaded file"))
		}
		staged = append(staged, sandboxproto.StageFile{ObjectKey: key, Path: names[i]})
	}
	return staged, nil
}

// baseName reduces a client-supplied file name to one path segment. Windows and
// POSIX separators are normalised before filepath.Base, so neither "../../x"
// nor "..\\x" can address a directory outside the session's upload prefix.
func baseName(name string) (string, bool) {
	base := filepath.Base(strings.ReplaceAll(name, `\`, "/"))
	switch {
	case base == "" || base == "." || base == ".." || base == "/":
		return "", false
	case len(base) > maxNameBytes:
		return "", false
	}
	for i := 0; i < len(base); i++ {
		if base[i] < 0x20 || base[i] == 0x7f {
			return "", false
		}
	}
	return base, true
}

// randomName returns a fresh hex identifier for one upload directory.
func randomName() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// toRunEvent maps a stored event onto the wire type, passing the AG-UI payload
// through unchanged.
func toRunEvent(e events.Event) *v1.RunEvent {
	return &v1.RunEvent{
		Seq:         e.Seq,
		Type:        string(e.Type),
		StepId:      e.StepID,
		Attempt:     e.Attempt,
		PayloadJson: string(e.Payload),
		Ts:          timestamppb.New(e.TS),
	}
}

// invalidArgument refuses a field that failed natsx.ValidID. It names the field
// and never echoes the value.
func invalidArgument(field string) error {
	return connect.NewError(connect.CodeInvalidArgument, fmt.Errorf("%s: %w", field, natsx.ErrInvalidID))
}

// senderError maps an ingress failure onto a Connect code. The ingress body is
// not forwarded: it is for the gateway's operator, not for the caller.
func senderError(err error) error {
	var httpErr *restatex.HTTPError
	if errors.As(err, &httpErr) {
		switch httpErr.Status {
		case http.StatusConflict:
			// The session already has an active run; the caller waits for it.
			return connect.NewError(connect.CodeFailedPrecondition, errors.New("run in progress"))
		case http.StatusBadRequest, http.StatusUnprocessableEntity:
			return connect.NewError(
				connect.CodeInvalidArgument,
				fmt.Errorf("session refused the message: %d", httpErr.Status),
			)
		}
		return connect.NewError(
			connect.CodeUnavailable,
			fmt.Errorf("session ingress returned %d", httpErr.Status),
		)
	}
	return connect.NewError(connect.CodeUnavailable, errors.New("session call failed"))
}
