// Package health serves apphost's health endpoints on its health listen address,
// which is loopback by default.
package health

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"net/http"
	"time"
)

const readinessTimeout = 2 * time.Second

// Handler serves GET and HEAD on /healthz and /readyz. Other paths are 404 and
// other methods are 405. Readiness always has a two-second overall deadline.
func Handler(ready func(context.Context) error) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("x-request-id", freshRequestID())
		if r.URL.Path != "/healthz" && r.URL.Path != "/readyz" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		if r.URL.Path == "/healthz" {
			w.WriteHeader(http.StatusOK)
			return
		}

		ctx, cancel := context.WithTimeout(r.Context(), readinessTimeout)
		defer cancel()
		result := make(chan error, 1)
		go func() {
			if ready == nil {
				result <- errors.New("readiness is not configured")
				return
			}
			result <- ready(ctx)
		}()
		select {
		case err := <-result:
			if err == nil {
				w.WriteHeader(http.StatusOK)
			} else {
				w.WriteHeader(http.StatusServiceUnavailable)
			}
		case <-ctx.Done():
			w.WriteHeader(http.StatusServiceUnavailable)
		}
	})
}

func freshRequestID() string {
	var random [16]byte
	_, _ = rand.Read(random[:])
	return hex.EncodeToString(random[:])
}
