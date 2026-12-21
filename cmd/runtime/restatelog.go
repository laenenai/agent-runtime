package main

import (
	"log/slog"

	"github.com/laenenai/agent-runtime/internal/restatex"
)

// withoutInvocationIDs keeps the invocation id out of every Restate endpoint
// log line above debug (R3 Task 16c; the filter is shared with
// internal/testenv since 16h).
func withoutInvocationIDs(h slog.Handler) slog.Handler { return restatex.InvocationIDAtDebug(h) }
