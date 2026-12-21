package agent

import (
	"context"
	"errors"
	"log/slog"
	"reflect"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// IssuerRegistry is the runtime's view of the accepted-app issuer registry.
// Current reads one issuer entry and its generation authoritatively; a KV-backed
// registry reads the generation from NATS before answering.
type IssuerRegistry interface {
	Current(ctx context.Context, iss string) (appauth.Issuer, error)
}

// noIssuerRegistryMsg is the one fixed log line for an app run stopped because
// the runtime holds a nil issuer registry.
const noIssuerRegistryMsg = "run stopped: the runtime has no issuer registry, so no app issuer can be checked"

// nilRegistry reports whether r is an interface holding a nil concrete value,
// such as a nil *appauth.Registry: such an interface is not == nil. Named
// functions, maps, slices and channels may implement the interface too.
func nilRegistry(r IssuerRegistry) bool {
	v := reflect.ValueOf(r)
	switch v.Kind() {
	case reflect.Chan, reflect.Func, reflect.Map, reflect.Pointer, reflect.Slice:
		return v.IsNil()
	default:
		return false
	}
}

// registryDecision is the journaled answer to one run step's registry check.
type registryDecision struct {
	// Unavailable is true when the registry could not be reached.
	Unavailable bool
	// Removed is true when the issuer's entry disappeared.
	Removed bool
	// Generation is the current entry's generation.
	Generation uint64
	// Capabilities is the current entry's capability map.
	Capabilities map[appauth.Capability]appauth.Endpoint
}

// checkIssuerRegistry reads the issuer entry before a step. The read lives in a
// Restate step, so a replay sees the answer the original execution saw even if
// the registry changed since. KV unreachable fails closed with
// registry_unavailable; a removed issuer stops with policy.
func (d *durableRun) checkIssuerRegistry() (string, error) {
	if !d.appThread {
		return "", nil
	}
	if d.w.Issuers == nil || nilRegistry(d.w.Issuers) {
		// cmd/runtime refuses to start without a registry; this is the
		// defence if none reaches the workflow anyway. An app run is never
		// checked against nothing: it stops, and the log says why.
		slog.Default().Error(noIssuerRegistryMsg)
		return stopRegistryPolicy, nil
	}
	decision, err := restate.Run(d.ctx, func(rc restate.RunContext) (registryDecision, error) {
		iss, err := d.w.Issuers.Current(rc, d.startedSettings.Iss)
		switch {
		case errors.Is(err, appauth.ErrUnavailable):
			return registryDecision{Unavailable: true}, nil
		case errors.Is(err, appauth.ErrRemoved):
			return registryDecision{Removed: true}, nil
		case err != nil:
			// A malformed entry also fails closed rather than letting the run
			// proceed on a registry that cannot be trusted.
			return registryDecision{Unavailable: true}, nil
		default:
			return registryDecision{Generation: iss.Generation, Capabilities: iss.Capabilities}, nil
		}
	})
	if err != nil {
		return "", err
	}
	d.registryGeneration = decision.Generation
	d.issuerCapabilities = decision.Capabilities
	if decision.Unavailable {
		return stopRegistryUnavailable, nil
	}
	if decision.Removed {
		return stopRegistryPolicy, nil
	}
	return "", nil
}
