package main

import (
	restate "github.com/restatedev/sdk-go"

	"github.com/laenenai/agent-runtime/internal/restatereg"
)

// restateServices are the receivers of every Restate service the runtime
// serves (internal/restatereg, since R3 Task 16h, so the ingress guard reads
// the same registration).
type restateServices = restatereg.Services

// restateDefinitions is every service definition the runtime registers, each
// with its handlers' ingress visibility and invocation retry policies (R3
// Task 16; docs/runbooks/restate-handlers.md). Restate reads these only at
// registration, so a change here needs a re-register.
func restateDefinitions(s restateServices) []restate.ServiceDefinition {
	return restatereg.Definitions(s)
}
