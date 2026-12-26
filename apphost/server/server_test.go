package server

import (
	"testing"
	"time"
)

func TestHealthServerTimeouts(t *testing.T) {
	server := newHealthServer()
	for _, tc := range []struct {
		name string
		got  time.Duration
		want time.Duration
	}{
		{name: "ReadHeaderTimeout", got: server.ReadHeaderTimeout, want: healthReadHeaderTimeout},
		{name: "ReadTimeout", got: server.ReadTimeout, want: healthReadTimeout},
		{name: "WriteTimeout", got: server.WriteTimeout, want: healthWriteTimeout},
		{name: "IdleTimeout", got: server.IdleTimeout, want: healthIdleTimeout},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if tc.got <= 0 {
				t.Fatalf("%s = %s, want a positive bound", tc.name, tc.got)
			}
			if tc.got != tc.want {
				t.Errorf("%s = %s, want %s", tc.name, tc.got, tc.want)
			}
		})
	}
}
