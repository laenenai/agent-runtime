package main

import (
	"context"

	"github.com/laenenai/agent-runtime/internal/modelcatalog"
)

// loadModelWindows reads LiteLLM's GET /model/info once at startup and returns
// each model name's input window. A model that reports no window is absent, so
// the caller's unknown-model default applies rather than a zero window.
//
// A failure is returned, not fatal: the runtime works with default windows, and
// the caller logs a warning. The error never carries the response body, which
// can include upstream credentials.
func loadModelWindows(ctx context.Context, litellmURL, apiKey string) (map[string]int, error) {
	listed, err := modelcatalog.FetchLiteLLM(ctx, litellmURL, apiKey)
	if err != nil {
		return nil, err
	}
	windows := make(map[string]int, len(listed))
	for model, window := range listed {
		if window > 0 {
			windows[model] = window
		}
	}
	return windows, nil
}
