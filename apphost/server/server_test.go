package server

import (
	"bytes"
	"context"
	"errors"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/delivery"
)

func TestOpenBlobsUsesTLSByDefault(t *testing.T) {
	listener, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen for S3 transport probe: %v", err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	credentialsPath := filepath.Join(t.TempDir(), "s3.json")
	if err := os.WriteFile(credentialsPath, []byte(`{"access_key_id":"test-access","secret_access_key":"test-secret"}`), 0o600); err != nil {
		t.Fatalf("write test S3 credentials: %v", err)
	}
	objects, err := openBlobs(t.Context(), &config.Settings{
		BlobBackend: "s3", S3Endpoint: listener.Addr().String(), S3Bucket: "transport-probe", S3Region: "us-east-1",
		S3CredentialsFile: credentialsPath,
	}, nil)
	if err != nil {
		t.Fatalf("openBlobs: %v", err)
	}
	type probeResult struct {
		firstByte byte
		err       error
	}
	probed := make(chan probeResult, 1)
	go func() {
		connection, acceptErr := listener.Accept()
		if acceptErr != nil {
			probed <- probeResult{err: acceptErr}
			return
		}
		defer func() { _ = connection.Close() }()
		if deadlineErr := connection.SetReadDeadline(time.Now().Add(5 * time.Second)); deadlineErr != nil {
			probed <- probeResult{err: deadlineErr}
			return
		}
		var first [1]byte
		_, readErr := connection.Read(first[:])
		probed <- probeResult{firstByte: first[0], err: readErr}
	}()
	ctx, cancel := context.WithTimeout(t.Context(), time.Second)
	defer cancel()
	_ = objects.Ping(ctx) // The probe closes the connection after identifying the transport.
	select {
	case result := <-probed:
		if result.err != nil {
			t.Fatalf("read first S3 transport byte: %v", result.err)
		}
		const tlsHandshake = 0x16
		if result.firstByte != tlsHandshake {
			t.Errorf("first S3 transport byte = %#x, want TLS handshake %#x", result.firstByte, tlsHandshake)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("S3 client did not connect to the transport probe")
	}
}

func TestLoadPageKeyUsesConfiguredFileInEveryMode(t *testing.T) {
	raw := bytes.Repeat([]byte{0x5a}, 32)
	keyPath := filepath.Join(t.TempDir(), "page-token.key")
	if err := os.WriteFile(keyPath, raw, 0o600); err != nil {
		t.Fatalf("write test page key: %v", err)
	}
	expectedKey, err := delivery.NewPageTokenKey(raw)
	if err != nil {
		t.Fatalf("construct expected page key: %v", err)
	}
	now := func() time.Time { return time.Unix(1_700_000_000, 0) }
	want := delivery.NewPageTokens(expectedKey, now).Encode(delivery.PageBinding{}, 7)
	for _, production := range []bool{false, true} {
		name := "dev-lab"
		if production {
			name = "production"
		}
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			key, err := loadPageKey(&config.Settings{Production: production, PageTokenKeyFile: keyPath}, logger)
			if err != nil {
				t.Fatalf("loadPageKey: %v", err)
			}
			if got := delivery.NewPageTokens(key, now).Encode(delivery.PageBinding{}, 7); got != want {
				t.Error("configured page-token key file was not used")
			}
			if logs.Len() != 0 {
				t.Errorf("configured page-token key produced a warning: %s", logs.String())
			}
		})
	}
}

func TestLoadPageKeyReturnsConfiguredFileErrorsInEveryMode(t *testing.T) {
	shortPath := filepath.Join(t.TempDir(), "short-page-token.key")
	if err := os.WriteFile(shortPath, []byte("short"), 0o600); err != nil {
		t.Fatalf("write short test page key: %v", err)
	}
	missingPath := filepath.Join(t.TempDir(), "missing-page-token.key")
	for _, production := range []bool{false, true} {
		for _, tc := range []struct {
			name string
			path string
		}{{name: "missing", path: missingPath}, {name: "wrong length", path: shortPath}} {
			name := "dev-lab"
			if production {
				name = "production"
			}
			t.Run(name+"/"+tc.name, func(t *testing.T) {
				var logs bytes.Buffer
				logger := slog.New(slog.NewTextHandler(&logs, nil))
				_, err := loadPageKey(&config.Settings{Production: production, PageTokenKeyFile: tc.path}, logger)
				if !errors.Is(err, config.ErrInvalidConfig) {
					t.Errorf("loadPageKey error = %v, want ErrInvalidConfig", err)
				}
				if logs.Len() != 0 {
					t.Errorf("configured page-token key failure produced an ephemeral-key warning: %s", logs.String())
				}
			})
		}
	}
}

func TestLoadPageKeyGeneratesEphemeralOnlyWhenUnsetOutsideProduction(t *testing.T) {
	for _, production := range []bool{false, true} {
		name := "dev-lab"
		if production {
			name = "production"
		}
		t.Run(name, func(t *testing.T) {
			var logs bytes.Buffer
			logger := slog.New(slog.NewTextHandler(&logs, nil))
			key, err := loadPageKey(&config.Settings{Production: production}, logger)
			if production {
				if !errors.Is(err, config.ErrInvalidConfig) {
					t.Errorf("loadPageKey error = %v, want ErrInvalidConfig", err)
				}
				if logs.Len() != 0 {
					t.Errorf("empty production key produced an ephemeral-key warning: %s", logs.String())
				}
				return
			}
			if err != nil {
				t.Fatalf("loadPageKey: %v", err)
			}
			if token := delivery.NewPageTokens(key, time.Now).Encode(delivery.PageBinding{}, 0); token == "" {
				t.Error("ephemeral page-token key is unusable")
			}
			if !bytes.Contains(logs.Bytes(), []byte("ephemeral page-token key")) {
				t.Errorf("ephemeral key warning = %q, want a warning", logs.String())
			}
		})
	}
}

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
