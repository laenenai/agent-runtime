package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

func TestModelWindowsFromLiteLLM(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/model/info" {
			t.Errorf("path = %q, want /model/info", r.URL.Path)
			http.NotFound(w, r)
			return
		}
		if got, want := r.Header.Get("Authorization"), "Bearer test-key"; got != want {
			t.Errorf("Authorization = %q, want %q", got, want)
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{
			"data": []map[string]any{
				{
					// Newer LiteLLM puts the window on the entry itself.
					"model_name":       "gpt-4o",
					"max_input_tokens": 128000,
				},
				{
					// Older LiteLLM nests it under model_info.
					"model_name": "glm-4.6",
					"model_info": map[string]any{
						"max_input_tokens": 200000,
					},
				},
				{
					// No window reported: leave it out so the caller falls
					// back to the default rather than treating 0 as a window.
					"model_name": "no-window",
				},
			},
		})
	}))
	t.Cleanup(srv.Close)

	got, err := loadModelWindows(context.Background(), srv.URL, "test-key")
	if err != nil {
		t.Fatalf("loadModelWindows: %v", err)
	}
	want := map[string]int{
		"gpt-4o":  128000,
		"glm-4.6": 200000,
	}
	if len(got) != len(want) {
		t.Fatalf("windows = %v, want %v", got, want)
	}
	for model, window := range want {
		if got[model] != window {
			t.Errorf("%s: window = %d, want %d", model, got[model], window)
		}
	}
}
