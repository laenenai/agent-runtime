package session

import (
	"context"
	"fmt"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
	"github.com/laenenai/agent-runtime/internal/tools"
)

// restateSandbox is the tool-facing sandbox for one run. It owns a Restate
// context rather than a connection: every operation is a durable request to
// the session's SandboxSession object, so a retried tool step resumes the
// command the bridge already completed instead of running it twice.
type restateSandbox struct {
	ctx  restate.Context
	sid  string
	req  EnsureRequest
	done bool
}

// NewRestateSandbox returns a tools.Sandbox backed by the named
// SandboxSession object. Ensure runs lazily on the first operation, so a run
// that never touches the sandbox never creates a VM.
//
// The context.Context argument of each tools.Sandbox method is deliberately
// ignored: the durable Restate context carries the invocation's cancellation
// and replay state, and mixing a plain context into a Restate call would lose
// both.
func NewRestateSandbox(ctx restate.Context, sid string, req EnsureRequest) tools.Sandbox {
	return &restateSandbox{ctx: ctx, sid: sid, req: req}
}

// Exec runs code in the session's sandbox.
func (s *restateSandbox) Exec(_ context.Context, lang, code string, timeoutSec int) (proto.Result, error) {
	res, err := s.do(proto.Command{
		Op:   proto.OpExec,
		Exec: &proto.ExecRequest{Lang: lang, Code: code, TimeoutSec: timeoutSec},
	})
	if err != nil {
		return proto.Result{}, err
	}
	return execOutcome(res)
}

// WriteFile writes data below the workspace root.
func (s *restateSandbox) WriteFile(_ context.Context, path string, data []byte) error {
	res, err := s.do(proto.Command{Op: proto.OpWriteFile, Path: path, Data: data})
	if err != nil {
		return err
	}
	return refusal(res)
}

// ReadFile reads path below the workspace root.
func (s *restateSandbox) ReadFile(_ context.Context, path string) ([]byte, error) {
	res, err := s.do(proto.Command{Op: proto.OpReadFile, Path: path})
	if err != nil {
		return nil, err
	}
	if err := refusal(res); err != nil {
		return nil, err
	}
	return res.Data, nil
}

// List returns the entries below path, relative to the workspace root.
func (s *restateSandbox) List(_ context.Context, path string) ([]proto.FileInfo, error) {
	res, err := s.do(proto.Command{Op: proto.OpList, Path: path})
	if err != nil {
		return nil, err
	}
	if err := refusal(res); err != nil {
		return nil, err
	}
	return res.Files, nil
}

// Export copies path to the tenant's workspace store and returns its key.
func (s *restateSandbox) Export(_ context.Context, path string) (string, error) {
	res, err := s.do(proto.Command{Op: proto.OpExport, Path: path})
	if err != nil {
		return "", err
	}
	if err := refusal(res); err != nil {
		return "", err
	}
	return res.ExportKey, nil
}

// ensure creates the sandbox on first use. It is idempotent on the object, so
// a replayed step does not create a second VM.
func (s *restateSandbox) ensure() error {
	if s.done {
		return nil
	}
	if !natsx.ValidID(s.sid) {
		return fmt.Errorf("session: sandbox id: %w", natsx.ErrInvalidID)
	}
	if _, err := restate.Object[Assignment](s.ctx, "SandboxSession", s.sid, "Ensure").Request(s.req); err != nil {
		return fmt.Errorf("session: ensure sandbox: %w", err)
	}
	s.done = true
	return nil
}

// do sends one command to the session's object.
func (s *restateSandbox) do(cmd proto.Command) (proto.Result, error) {
	if err := s.ensure(); err != nil {
		return proto.Result{}, err
	}
	res, err := restate.Object[proto.Result](s.ctx, "SandboxSession", s.sid, "Do").Request(cmd)
	if err != nil {
		return proto.Result{}, fmt.Errorf("session: sandbox command: %w", err)
	}
	return res, nil
}

// execOutcome maps an exec result onto what the tool layer expects. A result
// that never ran has no exit status; a refusal it carries is the model's
// mistake and becomes a tools.SandboxRefusal. With an exit status the command
// did run, so its result is data even when Error is set.
func execOutcome(res proto.Result) (proto.Result, error) {
	if res.Exit == nil {
		if err := refusal(res); err != nil {
			return res, err
		}
	}
	return res, nil
}

// refusal converts a node's model-visible refusal into the error tools maps to
// an error result. An infrastructure failure never arrives this way: it is a
// Go error from the Restate call itself.
func refusal(res proto.Result) error {
	if res.Error == "" {
		return nil
	}
	return &tools.SandboxRefusal{Msg: res.Error}
}
