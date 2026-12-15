// Package node is the per-node sandbox daemon (sandboxd) and the VM backends
// it drives.
//
// sandboxd claims one session at a time from the sandbox work queue, starts a
// VM for it, stages the session's files into its workspace, and then serves
// commands on that session's subject. It never talks to Restate: the trusted
// bridge consumes its results and completes the awakeables. That boundary is
// the point of the package — a sandbox node holds no authority beyond the
// subjects its NATS credentials allow.
//
// Every backend implements VMManager and is held to nodetest's conformance
// suite; see that package for the behaviour a backend must have.
package node

import (
	"context"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
)

// VMSpec is what one session asks a backend for. VCPU, MemMiB and
// WorkspaceMiB are limits; a backend that cannot enforce them (the local
// backend) ignores them.
type VMSpec struct {
	SessionID string
	Tenant    string
	Image     string

	VCPU         int
	MemMiB       int
	WorkspaceMiB int
}

// VMManager starts isolated sandboxes.
type VMManager interface {
	// Start creates and boots one sandbox for spec. It returns once envd is
	// reachable; the caller must Destroy the VM when the session ends.
	Start(ctx context.Context, spec VMSpec) (VM, error)
}

// VM is one running sandbox, reachable only through its envd client.
type VM interface {
	// Envd is the client for the sandbox's in-VM agent.
	Envd() *envd.Client
	// Destroy stops the sandbox and releases everything Start allocated. It
	// is idempotent: a second call returns nil.
	Destroy(ctx context.Context) error
}
