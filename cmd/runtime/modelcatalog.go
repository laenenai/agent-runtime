package main

import (
	"context"
	"log/slog"
	"time"

	"github.com/laenenai/agent-runtime/internal/modelcatalog"
)

// modelCatalogInterval is how often the runtime refreshes the deployment's model
// catalog from LiteLLM.
const modelCatalogInterval = time.Minute

// runModelCatalog writes the catalog once at start and then every interval
// until ctx is done. A fetch or write failure is a warning and leaves the last
// written document for staleness to age out; the error carries no API key or
// response body.
func runModelCatalog(ctx context.Context, writer *modelcatalog.Writer, interval time.Duration, logger *slog.Logger) {
	if logger == nil {
		logger = slog.Default()
	}
	if interval <= 0 {
		interval = modelCatalogInterval
	}
	write := func() {
		if err := writer.Write(ctx); err != nil && ctx.Err() == nil {
			logger.Warn("runtime: model catalog unavailable", "error", err)
		}
	}
	write()
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			write()
		}
	}
}
