// Package server composes apphost's process-level listeners. R1 serves one
// TLS 1.3 SkillDelivery listener selected by SNI, one pinned-client-cert admin
// listener, and a loopback health listener, with issuer-keyed stores behind all
// three and graceful, bounded shutdown.
package server

import (
	"context"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/laenenai/agent-runtime/apphost/admin"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/fsblob"
	"github.com/laenenai/agent-runtime/apphost/blob/s3blob"
	"github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/delivery"
	"github.com/laenenai/agent-runtime/apphost/health"
	"github.com/laenenai/agent-runtime/apphost/ratelimit"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/postgres"
	"github.com/laenenai/agent-runtime/apphost/vhost"
)

const (
	healthReadHeaderTimeout = 5 * time.Second
	healthReadTimeout       = 10 * time.Second
	healthWriteTimeout      = 10 * time.Second
	healthIdleTimeout       = 30 * time.Second

	appReadHeaderTimeout = 10 * time.Second
	appReadTimeout       = 30 * time.Second
	appWriteTimeout      = 120 * time.Second
	appIdleTimeout       = 120 * time.Second
	appMaxHeaderBytes    = 16 << 10

	gracefulShutdownTimeout = 10 * time.Second
)

// Overrides supplies process dependencies for tests. Nil fields use the real
// adapters selected by settings. A supplied Store is migrated when it
// implements the same Migrate method as postgres.Store.
type Overrides struct {
	Store      store.Store
	Blobs      blob.Store
	JWKSClient *http.Client
	Now        func() time.Time
}

// Addrs contains the bound addresses of the three real listeners. They are
// sent on RunWith's ready channel after all listeners have been opened.
type Addrs struct {
	App, Admin, Health string
}

// Run loads the real process dependencies and serves until ctx is cancelled
// or a listener fails. The CLI's --dev-lab guard remains the R1 production
// gate; Run itself composes the same validated settings as RunWith.
func Run(ctx context.Context, settings *config.Settings, logger *slog.Logger) error {
	return RunWith(ctx, settings, logger, Overrides{}, nil)
}

// RunWith composes the app, admin and health listeners, optionally with test
// dependencies, and blocks until ctx is cancelled or a listener fails. All
// listener shutdown shares one ten-second budget. When ready is non-nil, the
// actual bound addresses are sent after all three sockets are open.
func RunWith(ctx context.Context, settings *config.Settings, logger *slog.Logger, overrides Overrides, ready chan<- Addrs) (returnErr error) {
	if settings == nil {
		return fmt.Errorf("%w: settings are required", config.ErrInvalidConfig)
	}
	if err := settings.Validate(); err != nil {
		return err
	}
	if logger == nil {
		logger = slog.Default()
	}
	now := overrides.Now
	if now == nil {
		now = time.Now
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
	admins, err := config.LoadAdmins(adminsRaw, apps)
	if err != nil {
		return err
	}

	registryStore := overrides.Store
	var ownedPostgres *postgres.Store
	if registryStore == nil {
		ownedPostgres, err = postgres.Open(ctx, postgres.Config{DSN: settings.DatabaseURL})
		if err != nil {
			return fmt.Errorf("apphost/server: open Postgres: %w", err)
		}
		registryStore = ownedPostgres
	}
	if ownedPostgres != nil {
		defer ownedPostgres.Close()
	}
	if migrator, ok := registryStore.(interface{ Migrate(context.Context) error }); ok {
		if err := migrator.Migrate(ctx); err != nil {
			return fmt.Errorf("apphost/server: migrate Postgres: %w", err)
		}
	}

	objects, err := openBlobs(ctx, settings, overrides.Blobs)
	if err != nil {
		return err
	}
	pageKey, err := loadPageKey(settings, logger)
	if err != nil {
		return err
	}
	limiter := ratelimit.NewBounded(ratelimit.Defaults, now, settings.RateLimitMaxKeys)
	pages := delivery.NewPageTokens(pageKey, now)
	deliveryService := delivery.NewService(delivery.Deps{
		Store: registryStore, Pages: pages, Limiter: limiter, Logger: logger, Now: now,
	})
	router, err := vhost.NewRouter(apps, vhost.Deps{
		Store: registryStore, Blobs: objects, Limiter: limiter, Logger: logger, Now: now, JWKSClient: overrides.JWKSClient,
	}, deliveryService.RPCHandler, func(host *vhost.Host) http.Handler {
		return deliveryService.BundleHandler(host, objects, settings.MaxConcurrentBundles)
	})
	if err != nil {
		return fmt.Errorf("%w: app TLS or runtime configuration is invalid", config.ErrInvalidConfig)
	}
	adminAPI, err := admin.NewServer(admin.Config{
		Admins: admins, Apps: apps, Store: registryStore, Blobs: objects,
		Logger: logger, Now: now, AllowSelfApprove: settings.AllowSelfApprove,
	})
	if err != nil {
		return fmt.Errorf("apphost/server: build admin API: %w", err)
	}
	adminTLS, err := admin.TLSConfig(settings.AdminTLSCertFile, settings.AdminTLSKeyFile)
	if err != nil {
		return fmt.Errorf("%w: admin_tls_cert_file/admin_tls_key_file is invalid", config.ErrInvalidConfig)
	}

	appListener, adminListener, healthListener, err := openListeners(ctx, settings)
	if err != nil {
		return err
	}
	defer func() {
		_ = appListener.Close()
		_ = adminListener.Close()
		_ = healthListener.Close()
	}()

	appServer := newAppServer(router)
	appServer.TLSConfig = router.TLSConfig()
	adminServer := newAdminServer(adminAPI.Handler())
	adminServer.TLSConfig = adminTLS
	healthServer := newHealthServer()
	healthServer.Handler = health.Handler(func(ctx context.Context) error {
		if err := registryStore.Ping(ctx); err != nil {
			return fmt.Errorf("apphost/server: registry readiness: %w", err)
		}
		if err := objects.Ping(ctx); err != nil {
			return fmt.Errorf("apphost/server: blob readiness: %w", err)
		}
		return nil
	})

	type listenerResult struct {
		name string
		err  error
	}
	serveErrors := make(chan listenerResult, 3)
	go func() { serveErrors <- listenerResult{name: "app", err: appServer.ServeTLS(appListener, "", "")} }()
	go func() { serveErrors <- listenerResult{name: "admin", err: adminServer.ServeTLS(adminListener, "", "")} }()
	go func() { serveErrors <- listenerResult{name: "health", err: healthServer.Serve(healthListener)} }()

	var failed string
	var serveErr error
	waitFor := 3
	awaitRequests := true
	if ready != nil {
		select {
		case ready <- Addrs{App: appListener.Addr().String(), Admin: adminListener.Addr().String(), Health: healthListener.Addr().String()}:
		case result := <-serveErrors:
			waitFor--
			awaitRequests = false
			if !errors.Is(result.err, http.ErrServerClosed) {
				failed, serveErr = result.name, result.err
			}
		case <-ctx.Done():
			awaitRequests = false
		}
	}

	if awaitRequests {
		select {
		case result := <-serveErrors:
			waitFor--
			if !errors.Is(result.err, http.ErrServerClosed) {
				failed, serveErr = result.name, result.err
			}
		case <-ctx.Done():
		}
	}
	shutdownCtx, cancelShutdown := context.WithTimeout(context.WithoutCancel(ctx), gracefulShutdownTimeout)
	defer cancelShutdown()
	for name, server := range map[string]*http.Server{"app": appServer, "admin": adminServer, "health": healthServer} {
		if err := server.Shutdown(shutdownCtx); err != nil {
			_ = server.Close()
			if serveErr == nil {
				failed, serveErr = name, err
			}
		}
	}
	for range waitFor {
		result := <-serveErrors
		if result.err != nil && !errors.Is(result.err, http.ErrServerClosed) && serveErr == nil {
			failed, serveErr = result.name, result.err
		}
	}
	if serveErr != nil {
		return serveFailure(failed, serveErr)
	}
	return nil
}

func openListeners(ctx context.Context, settings *config.Settings) (app, admin, health net.Listener, returnErr error) {
	listen := func(name, address string) (net.Listener, error) {
		listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", address)
		if err != nil {
			return nil, fmt.Errorf("apphost/server: start %s listener: %w", name, err)
		}
		return listener, nil
	}
	app, returnErr = listen("app", settings.Listen)
	if returnErr != nil {
		return nil, nil, nil, returnErr
	}
	defer func(listener net.Listener) {
		if returnErr != nil {
			_ = listener.Close()
		}
	}(app)
	admin, returnErr = listen("admin", settings.AdminListen)
	if returnErr != nil {
		return nil, nil, nil, returnErr
	}
	defer func(listener net.Listener) {
		if returnErr != nil {
			_ = listener.Close()
		}
	}(admin)
	health, returnErr = listen("health", settings.HealthListen)
	if returnErr != nil {
		return nil, nil, nil, returnErr
	}
	return app, admin, health, nil
}

func serveFailure(name string, err error) error {
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return fmt.Errorf("apphost/server: serve %s: %w", name, err)
}

func openBlobs(ctx context.Context, settings *config.Settings, override blob.Store) (blob.Store, error) {
	if override != nil {
		return override, nil
	}
	switch settings.BlobBackend {
	case "fs":
		if settings.BlobDir == "" {
			return nil, fmt.Errorf("%w: blob_dir is required for the fs backend", config.ErrInvalidConfig)
		}
		objects, err := fsblob.New(settings.BlobDir)
		if err != nil {
			return nil, fmt.Errorf("apphost/server: open filesystem blob store: %w", err)
		}
		return objects, nil
	case "s3":
		if settings.S3Endpoint == "" || settings.S3Bucket == "" || settings.S3Region == "" {
			return nil, fmt.Errorf("%w: s3 endpoint, bucket and region are required", config.ErrInvalidConfig)
		}
		credentials, err := readS3Credentials(settings.S3CredentialsFile)
		if err != nil {
			return nil, err
		}
		objects, err := s3blob.New(ctx, s3blob.Config{
			Endpoint: settings.S3Endpoint, Bucket: settings.S3Bucket, Region: settings.S3Region,
			Credentials: credentials, Secure: !settings.S3Insecure,
		})
		if err != nil {
			return nil, fmt.Errorf("apphost/server: open S3 blob store: %w", err)
		}
		return objects, nil
	default:
		return nil, fmt.Errorf("%w: blob backend is unsupported", config.ErrInvalidConfig)
	}
}

type s3CredentialsDocument struct {
	AccessKeyID     string `json:"access_key_id"`
	SecretAccessKey string `json:"secret_access_key"`
}

func readS3Credentials(path string) (config.S3Credentials, error) {
	if path == "" {
		return config.S3Credentials{}, fmt.Errorf("%w: s3_credentials_file is required", config.ErrInvalidConfig)
	}
	file, err := os.Open(path) // #nosec G304 -- the operator explicitly chose this credential file.
	if err != nil {
		return config.S3Credentials{}, fmt.Errorf("%w: s3_credentials_file is unreadable", config.ErrInvalidConfig)
	}
	defer func() { _ = file.Close() }()
	decoder := json.NewDecoder(io.LimitReader(file, 16<<10))
	decoder.DisallowUnknownFields()
	var document s3CredentialsDocument
	if err := decoder.Decode(&document); err != nil || document.AccessKeyID == "" || document.SecretAccessKey == "" {
		return config.S3Credentials{}, fmt.Errorf("%w: s3_credentials_file is invalid", config.ErrInvalidConfig)
	}
	var extra any
	if err := decoder.Decode(&extra); !errors.Is(err, io.EOF) {
		return config.S3Credentials{}, fmt.Errorf("%w: s3_credentials_file is invalid", config.ErrInvalidConfig)
	}
	return config.NewS3Credentials(document.AccessKeyID, document.SecretAccessKey), nil
}

func loadPageKey(settings *config.Settings, logger *slog.Logger) (delivery.PageTokenKey, error) {
	var raw []byte
	if settings.PageTokenKeyFile != "" || settings.Production {
		var err error
		raw, err = os.ReadFile(settings.PageTokenKeyFile) // #nosec G304 -- the operator explicitly chose this key file.
		if err != nil {
			return delivery.PageTokenKey{}, fmt.Errorf("%w: page_token_key_file is unreadable", config.ErrInvalidConfig)
		}
	} else {
		raw = make([]byte, 32)
		if _, err := rand.Read(raw); err != nil {
			return delivery.PageTokenKey{}, fmt.Errorf("apphost/server: generate page-token key: %w", err)
		}
		logger.Warn("using an ephemeral page-token key outside production")
	}
	key, err := delivery.NewPageTokenKey(raw)
	if err != nil {
		return delivery.PageTokenKey{}, fmt.Errorf("%w: page_token_key_file must contain exactly 32 bytes", config.ErrInvalidConfig)
	}
	return key, nil
}

func newAppServer(handler http.Handler) *http.Server {
	return &http.Server{
		Handler: handler, ReadHeaderTimeout: appReadHeaderTimeout, ReadTimeout: appReadTimeout,
		WriteTimeout: appWriteTimeout, IdleTimeout: appIdleTimeout, MaxHeaderBytes: appMaxHeaderBytes,
	}
}

func newAdminServer(handler http.Handler) *http.Server {
	return newAppServer(handler)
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
