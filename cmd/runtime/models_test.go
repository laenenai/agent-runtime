package main

import (
	"fmt"
	"log/slog"
	"strings"
	"testing"
)

// manyModelSettings returns n model names and a covering MODEL_CLASSES value.
func manyModelSettings(n int) (models, classes string) {
	names := make([]string, n)
	entries := make([]string, n)
	for i := 0; i < n; i++ {
		name := fmt.Sprintf("model-%02d", i)
		names[i] = name
		entries[i] = name + "=local"
	}
	return strings.Join(names, ","), strings.Join(entries, ",")
}

// TestRunRefusesInvalidModelSettings proves start-up refuses an unclassified
// model and a model list over the catalog's 64-model limit.
func TestRunRefusesInvalidModelSettings(t *testing.T) {
	previous := slog.Default()
	t.Cleanup(func() { slog.SetDefault(previous) })
	tooManyModels, tooManyClasses := manyModelSettings(65)
	tests := []struct {
		name       string
		models     string
		classes    string
		wantErrSub string
	}{
		{
			name:       "model without class",
			models:     "unclassified-model",
			classes:    "",
			wantErrSub: "has no class",
		},
		{
			name:       "more than 64 models",
			models:     tooManyModels,
			classes:    tooManyClasses,
			wantErrSub: "at most 64",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Setenv("OTEL_EXPORTER_OTLP_ENDPOINT", "")
			t.Setenv("RUNTIME_ENV", "")
			t.Setenv("MODELS", tc.models)
			t.Setenv("MODEL", "")
			t.Setenv("MODEL_CLASSES", tc.classes)
			t.Setenv("LITELLM_URL", "")
			err := run()
			if err == nil || !strings.Contains(err.Error(), tc.wantErrSub) {
				t.Fatalf("run() error = %v, want an error containing %q", err, tc.wantErrSub)
			}
		})
	}
}
