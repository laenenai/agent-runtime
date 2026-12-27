package testenv

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/testcontainers/testcontainers-go"
)

// TestStartRestateRetriesWithFreshAttemptContext proves each container
// start gets a complete timeout budget: after the first fake Docker attempt
// actually reaches its deadline, the second still receives a live context.
func TestStartRestateRetriesWithFreshAttemptContext(t *testing.T) {
	previousRun := restateRun
	previousTimeout := restateStartAttemptTimeout
	t.Cleanup(func() {
		restateRun = previousRun
		restateStartAttemptTimeout = previousTimeout
	})
	restateStartAttemptTimeout = 25 * time.Millisecond
	var attempts []context.Context
	secondAttemptLive := false
	restateRun = func(ctx context.Context, _ int) (testcontainers.Container, error) {
		attempts = append(attempts, ctx)
		if len(attempts) == 1 {
			<-ctx.Done()
			return nil, ctx.Err()
		}
		secondAttemptLive = ctx.Err() == nil
		return nil, nil
	}
	if _, err := startRestate(t, 12345); err != nil {
		t.Fatalf("start Restate after a transient first failure: %v", err)
	}
	if len(attempts) != 2 {
		t.Fatalf("start Restate made %d attempts, want 2", len(attempts))
	}
	if attempts[0] == attempts[1] {
		t.Fatal("both start attempts shared one context")
	}
	if !errors.Is(attempts[0].Err(), context.DeadlineExceeded) {
		t.Fatalf("first attempt context = %v, want deadline exceeded", attempts[0].Err())
	}
	if !secondAttemptLive {
		t.Fatal("second attempt inherited a canceled or expired context")
	}
}

// TestRegisterRetriesTransientDiscovery proves only Restate's transient
// META0003 discovery failure is retried, every retry carries a complete
// request body, and the retry count stays bounded. Returning after the first
// response turns the recoverable and persistent cases red.
func TestRegisterRetriesTransientDiscovery(t *testing.T) {
	tests := []struct {
		name         string
		failures     int
		transient    bool
		wantAttempts int
		wantErr      bool
	}{
		{name: "recovers after tunnel starts answering HTTP", failures: 2, transient: true, wantAttempts: 3},
		{name: "persistent discovery failure is bounded", failures: 3, transient: true, wantAttempts: 3, wantErr: true},
		{name: "permanent admin failure is not retried", failures: 1, wantAttempts: 1, wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attempts := 0
			admin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				attempts++
				var request struct {
					URI       string `json:"uri"`
					Force     bool   `json:"force"`
					UseHTTP11 bool   `json:"use_http_11"`
				}
				if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
					t.Errorf("decode registration request: %v", err)
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				if request.URI != "http://host.testcontainers.internal:12345" || !request.Force || !request.UseHTTP11 {
					t.Errorf("registration request = %+v", request)
				}
				if attempts <= tt.failures {
					w.WriteHeader(http.StatusInternalServerError)
					if tt.transient {
						_, _ = w.Write([]byte(`{"error":"[META0003] invalid HTTP version parsed"}`))
					} else {
						_, _ = w.Write([]byte(`{"error":"bad deployment"}`))
					}
					return
				}
				w.WriteHeader(http.StatusCreated)
			}))
			defer admin.Close()
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
			defer cancel()

			err := register(ctx, admin.URL, "http://host.testcontainers.internal:12345")
			if (err != nil) != tt.wantErr {
				t.Fatalf("register error = %v, wantErr %t", err, tt.wantErr)
			}
			if attempts != tt.wantAttempts {
				t.Fatalf("register made %d attempts, want %d", attempts, tt.wantAttempts)
			}
		})
	}
}
