// Package server composes apphost's process-level listeners. R1 Task 1 starts
// only the health listener; later tasks add the app and admin listeners.
package server

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/health"
)

const (
	healthReadHeaderTimeout = 5 * time.Second
	healthReadTimeout       = 10 * time.Second
	healthWriteTimeout      = 10 * time.Second
	healthIdleTimeout       = 30 * time.Second
)

// Run loads configuration, starts the health listener and blocks until ctx is
// cancelled or the listener fails. Shutdown is bounded to five seconds.
func Run(ctx context.Context, settings *config.Settings, logger *slog.Logger) error {
	if settings == nil {
		return fmt.Errorf("%w: settings are required", config.ErrInvalidConfig)
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	appsRaw, err := readConfigFile(settings.AppsFile, "APPHOST_APPS_FILE")
	if err != nil {
		return err
	}
	apps, err := config.LoadApps(appsRaw, settings.Production)
	if err != nil {
		return err
	}
	adminsRaw, err := readConfigFile(settings.AdminsFile, "APPHOST_ADMINS_FILE")
	if err != nil {
		return err
	}
	if _, err := config.LoadAdmins(adminsRaw, apps); err != nil {
		return err
	}

	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", settings.HealthListen)
	if err != nil {
		return fmt.Errorf("apphost/server: start health listener: %w", err)
	}
	defer func() { _ = listener.Close() }()
	httpServer := newHealthServer()
	serveErrors := make(chan error, 1)
	go func() { serveErrors <- httpServer.Serve(listener) }()

	select {
	case err := <-serveErrors:
		if errors.Is(err, http.ErrServerClosed) {
			return nil
		}
		return fmt.Errorf("apphost/server: serve health: %w", err)
	case <-ctx.Done():
		shutdownContext, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		shutdownErr := httpServer.Shutdown(shutdownContext)
		cancel()
		if shutdownErr != nil {
			_ = httpServer.Close()
		}
		serveErr := <-serveErrors
		_ = logger // logging is added with the later listeners.
		if shutdownErr != nil {
			return fmt.Errorf("apphost/server: health shutdown: %w", shutdownErr)
		}
		if serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			return fmt.Errorf("apphost/server: stop health: %w", serveErr)
		}
		return nil
	}
}

func newHealthServer() *http.Server {
	return &http.Server{
		Handler:           health.Handler(func(context.Context) error { return nil }),
		ReadHeaderTimeout: healthReadHeaderTimeout,
		ReadTimeout:       healthReadTimeout,
		WriteTimeout:      healthWriteTimeout,
		IdleTimeout:       healthIdleTimeout,
	}
}

func readConfigFile(path, environmentName string) ([]byte, error) {
	raw, err := os.ReadFile(path) // #nosec G304 -- the operator explicitly chose this configuration file.
	if err != nil {
		return nil, fmt.Errorf("%w: %s is unreadable", config.ErrInvalidConfig, environmentName)
	}
	return raw, nil
}
