package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"

	"github.com/laenenai/agent-runtime/internal/callerauth"
	"github.com/laenenai/agent-runtime/internal/runsignals"
)

// devRuntimeKID is the kid of the ephemeral runtime-internal key a
// development runtime makes when no caller key is configured.
const devRuntimeKID = "dev-ephemeral-runtime"

// loadCallerAuth loads the runtime's caller identity (role runtime-internal,
// for its own goroutines' ingress calls) and the caller registry
// RunSignals/Transition verifies against. Production fails closed: a missing
// or empty registry, or a missing runtime key, stops start-up. A development
// runtime with no registry configured makes an ephemeral runtime-internal key
// and trusts only it, so its own goroutines work and every other caller
// (apigw included) is refused until CALLER_REGISTRY_FILE is set (dev.sh sets
// it).
func loadCallerAuth(ctx context.Context, production bool) (*callerauth.Signer, *callerauth.Registry, error) {
	signer, err := callerauth.LoadSignerFromEnv(ctx, callerauth.RoleRuntimeInternal)
	if err != nil {
		return nil, nil, fmt.Errorf("runtime: caller signing key: %w", err)
	}
	registry, err := callerauth.LoadRegistryFromEnv(ctx)
	if err != nil {
		return nil, nil, fmt.Errorf("runtime: caller registry: %w", err)
	}
	if production {
		if registry.Empty() {
			return nil, nil, errors.New("runtime: production requires a caller registry (" + callerauth.EnvRegistryFile + " or " + callerauth.EnvRegistryBao + ")")
		}
		if signer == nil {
			return nil, nil, errors.New("runtime: production requires the runtime-internal caller key (" + callerauth.EnvSigningKeyFile + " or " + callerauth.EnvSigningKeyBao + ")")
		}
		if !registry.Allows(callerauth.RoleRuntimeInternal, runsignals.TransitionAudience) {
			return nil, nil, errors.New("runtime: the caller registry does not list runtime-internal for RunSignals/Transition")
		}
		return signer, registry, nil
	}
	if registry.Empty() {
		if signer == nil {
			signer, err = callerauth.NewEphemeralSigner(callerauth.RoleRuntimeInternal, devRuntimeKID)
			if err != nil {
				return nil, nil, fmt.Errorf("runtime: caller signing key: %w", err)
			}
		}
		registry, err = callerauth.RegistryFor(map[callerauth.Role][]string{
			callerauth.RoleRuntimeInternal: {runsignals.TransitionAudience},
		}, signer)
		if err != nil {
			return nil, nil, fmt.Errorf("runtime: caller registry: %w", err)
		}
		slog.Warn("runtime: no caller registry; RunSignals/Transition trusts only this runtime's own key and refuses apigw",
			"setting", callerauth.EnvRegistryFile)
		return signer, registry, nil
	}
	if signer == nil {
		slog.Warn("runtime: no caller signing key; the runtime's own Transition calls will be refused",
			"setting", callerauth.EnvSigningKeyFile)
	}
	return signer, registry, nil
}
