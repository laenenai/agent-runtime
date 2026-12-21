package testenv

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// RelayServiceName is the test-only service Relay registers.
const RelayServiceName = "TestRelay"

// The target kinds a relay request names.
const (
	RelayService  = "service"
	RelayObject   = "object"
	RelayWorkflow = "workflow"
)

// RelayRequest is one call the relay makes from inside a Restate invocation.
type RelayRequest struct {
	Kind    string          `json:"kind"`
	Service string          `json:"service"`
	Key     string          `json:"key,omitempty"`
	Handler string          `json:"handler"`
	Input   json.RawMessage `json:"input,omitempty"`
	// VoidOutput marks a handler that returns no value.
	VoidOutput bool `json:"void_output,omitempty"`
	// Send makes a one-way call and returns at once.
	Send bool `json:"send,omitempty"`
}

// relay calls a handler from a Restate context, so a test reaches an
// ingress-private handler the way the runtime does: never through the ingress.
type relay struct{}

func (relay) ServiceName() string { return RelayServiceName }

// Call makes req's call and returns the handler's output.
func (relay) Call(ctx restate.Context, req RelayRequest) (json.RawMessage, error) {
	var in any = restate.Void{}
	if len(req.Input) > 0 {
		in = req.Input
	}
	if req.Send {
		switch req.Kind {
		case RelayService:
			restate.ServiceSend(ctx, req.Service, req.Handler).Send(in)
		case RelayObject:
			restate.ObjectSend(ctx, req.Service, req.Key, req.Handler).Send(in)
		case RelayWorkflow:
			restate.WorkflowSend(ctx, req.Service, req.Key, req.Handler).Send(in)
		default:
			return nil, restate.TerminalErrorf("relay: unknown kind %q", req.Kind)
		}
		return nil, nil
	}
	if req.VoidOutput {
		var err error
		switch req.Kind {
		case RelayService:
			_, err = restate.Service[restate.Void](ctx, req.Service, req.Handler).Request(in)
		case RelayObject:
			_, err = restate.Object[restate.Void](ctx, req.Service, req.Key, req.Handler).Request(in)
		case RelayWorkflow:
			_, err = restate.Workflow[restate.Void](ctx, req.Service, req.Key, req.Handler).Request(in)
		default:
			return nil, restate.TerminalErrorf("relay: unknown kind %q", req.Kind)
		}
		return nil, err
	}
	switch req.Kind {
	case RelayService:
		return restate.Service[json.RawMessage](ctx, req.Service, req.Handler).Request(in)
	case RelayObject:
		return restate.Object[json.RawMessage](ctx, req.Service, req.Key, req.Handler).Request(in)
	case RelayWorkflow:
		return restate.Workflow[json.RawMessage](ctx, req.Service, req.Key, req.Handler).Request(in)
	default:
		return nil, restate.TerminalErrorf("relay: unknown kind %q", req.Kind)
	}
}

// relayDefinition is the test-only service that calls other handlers from
// inside a Restate invocation. RestateEndpoint binds it next to the services
// under test; call it through RelayCall or RelaySend. Ingress-private handlers
// refuse the ingress, so a test that drives one directly must go through a
// Restate context, as the runtime itself does.
func relayDefinition() restate.ServiceDefinition { return restate.Reflect(relay{}) }

// RelayCall calls kind service/key/handler with in through the relay on ing's
// endpoint and decodes the result into out (nil for a handler with no
// output; in nil for one with no input). A handler error comes back as the
// ingress's *restatex.HTTPError.
func RelayCall(ctx context.Context, ing *restatex.Ingress, kind, service, key, handler string, in, out any) error {
	req, err := relayRequest(kind, service, key, handler, in)
	if err != nil {
		return err
	}
	req.VoidOutput = out == nil
	var raw json.RawMessage
	if err := ing.Call(ctx, RelayServiceName, "", "Call", req, &raw); err != nil {
		return err
	}
	if out == nil {
		return nil
	}
	if err := json.Unmarshal(raw, out); err != nil {
		return fmt.Errorf("testenv: relay: decode %s/%s output: %w", service, handler, err)
	}
	return nil
}

// RelaySend sends kind service/key/handler with in one way through the relay
// on ing's endpoint.
func RelaySend(ctx context.Context, ing *restatex.Ingress, kind, service, key, handler string, in any) error {
	req, err := relayRequest(kind, service, key, handler, in)
	if err != nil {
		return err
	}
	req.Send = true
	return ing.Call(ctx, RelayServiceName, "", "Call", req, nil)
}

func relayRequest(kind, service, key, handler string, in any) (RelayRequest, error) {
	req := RelayRequest{Kind: kind, Service: service, Key: key, Handler: handler}
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return RelayRequest{}, fmt.Errorf("testenv: relay: encode %s/%s input: %w", service, handler, err)
		}
		req.Input = b
	}
	return req, nil
}

// ErrDetail is err's text plus, for an ingress *restatex.HTTPError anywhere in
// its chain, the server's raw body (HTTPError.Debug), which Error() no longer
// carries (R3 Task 16h). A test that asserts on a handler's terminal message
// reads it through this; production code never sees the body above DEBUG.
func ErrDetail(err error) string {
	if err == nil {
		return ""
	}
	var herr *restatex.HTTPError
	if errors.As(err, &herr) {
		return err.Error() + ": " + herr.Debug()
	}
	return err.Error()
}
