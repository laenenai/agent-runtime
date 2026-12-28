package server

import (
	"context"
	"net"
	"net/http"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
)

func TestAppAndAdminServerTimeouts(t *testing.T) {
	for kind, server := range map[string]*http.Server{
		"app": newAppServer(http.NotFoundHandler()), "admin": newAdminServer(http.NotFoundHandler()),
	} {
		t.Run(kind, func(t *testing.T) {
			if server.ReadHeaderTimeout != 10*time.Second {
				t.Errorf("ReadHeaderTimeout = %s, want 10s", server.ReadHeaderTimeout)
			}
			if server.ReadTimeout != 30*time.Second {
				t.Errorf("ReadTimeout = %s, want 30s", server.ReadTimeout)
			}
			if server.WriteTimeout != 120*time.Second {
				t.Errorf("WriteTimeout = %s, want 120s", server.WriteTimeout)
			}
			if server.IdleTimeout != 120*time.Second {
				t.Errorf("IdleTimeout = %s, want 120s", server.IdleTimeout)
			}
			if server.MaxHeaderBytes != 16<<10 {
				t.Errorf("MaxHeaderBytes = %d, want %d", server.MaxHeaderBytes, 16<<10)
			}
		})
	}
}

func TestOpenListenersClosesEarlierSocketsOnFailure(t *testing.T) {
	reserved, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve app address: %v", err)
	}
	appAddress := reserved.Addr().String()
	_ = reserved.Close()
	blocked, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve blocked admin address: %v", err)
	}
	t.Cleanup(func() { _ = blocked.Close() })

	app, admin, health, err := openListeners(context.Background(), &config.Settings{
		Listen: appAddress, AdminListen: blocked.Addr().String(), HealthListen: "127.0.0.1:0",
	})
	if err == nil {
		t.Fatal("openListeners accepted an occupied admin address")
	}
	if app != nil || admin != nil || health != nil {
		t.Fatal("openListeners returned a listener after the failure")
	}
	rebound, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", appAddress)
	if err != nil {
		t.Fatalf("app listener remained open after the admin bind failure: %v", err)
	}
	_ = rebound.Close()
}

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
