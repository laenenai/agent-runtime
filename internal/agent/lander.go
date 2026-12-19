package agent

import (
	"context"

	"github.com/laenenai/agent-runtime/internal/labels"
)

// Pending is what the runtime knows about an approval when it lands a held run.
// It carries no arguments or messages: those stay sealed in the held state.
type Pending struct {
	ApprovalID string
	Tool       string
	ActionHash string
	Label      labels.Label
	HeldUntil  int64
}

// Lander hands a held run awaiting approval to the app. In R3 the only
// implementation is noopLander; R4 replaces it with LandRun.
type Lander interface {
	LandAwaitingApproval(ctx context.Context, run string, p Pending) error
}

// R4: LandRun.
type noopLander struct{}

// LandAwaitingApproval does nothing in R3.
func (noopLander) LandAwaitingApproval(context.Context, string, Pending) error { return nil }
