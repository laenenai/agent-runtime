package agent

import (
	"context"
	"errors"

	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/appauth"
)

// IssuerRegistry is the runtime's view of the accepted-app issuer registry.
// Current reads one issuer entry and its generation authoritatively; a KV-backed
// registry reads the generation from NATS before answering.
type IssuerRegistry interface {
	Current(ctx context.Context, iss string) (appauth.Issuer, error)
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
	if !d.appThread || d.w.Issuers == nil {
		return "", nil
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
