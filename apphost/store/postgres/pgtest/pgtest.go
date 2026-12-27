// Package pgtest gives each test a fresh database on either
// TEST_DATABASE_URL or an isolated pgvector container. It never renders DSNs.
package pgtest

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net/url"
	"os"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"

	"github.com/laenenai/agent-runtime/apphost/config"
)

const postgresImage = "pgvector/pgvector:pg18"

// New creates a uniquely named database and cleans it up with the test. It
// skips in short mode and when the container provider is unhealthy.
func New(t *testing.T) config.DSN {
	t.Helper()
	if testing.Short() {
		t.Skip("apphost Postgres tests require a database")
	}
	testcontainers.SkipIfProviderIsNotHealthy(t)

	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	rawDSN := os.Getenv("TEST_DATABASE_URL")
	if rawDSN == "" {
		container, err := tcpostgres.Run(ctx, postgresImage,
			tcpostgres.WithDatabase("postgres"),
			tcpostgres.WithUsername("apphost"),
			tcpostgres.WithPassword("apphost"),
			tcpostgres.BasicWaitStrategies(),
		)
		if err != nil {
			t.Fatal("pgtest: start Postgres container")
		}
		t.Cleanup(func() {
			cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
			defer cleanupCancel()
			if err := container.Terminate(cleanupCtx); err != nil {
				t.Error("pgtest: stop Postgres container")
			}
		})
		rawDSN, err = container.ConnectionString(ctx, "sslmode=disable")
		if err != nil {
			t.Fatal("pgtest: build Postgres connection")
		}
	}

	parsed, err := url.Parse(rawDSN)
	if err != nil || parsed.Scheme == "" {
		t.Fatal("pgtest: invalid Postgres connection configuration")
	}
	admin, err := pgx.Connect(ctx, rawDSN)
	if err != nil {
		t.Fatal("pgtest: connect to Postgres")
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		if err := admin.Close(cleanupCtx); err != nil {
			t.Error("pgtest: close administrative connection")
		}
	})

	var random [8]byte
	if _, err := rand.Read(random[:]); err != nil {
		t.Fatal("pgtest: generate database name")
	}
	databaseName := "apphost_" + hex.EncodeToString(random[:])
	quotedName := pgx.Identifier{databaseName}.Sanitize()
	if _, err := admin.Exec(ctx, "CREATE DATABASE "+quotedName); err != nil {
		t.Fatal("pgtest: create fresh database")
	}
	t.Cleanup(func() {
		cleanupCtx, cleanupCancel := context.WithTimeout(context.Background(), time.Minute)
		defer cleanupCancel()
		if _, err := admin.Exec(cleanupCtx, "DROP DATABASE "+quotedName); err != nil {
			t.Error("pgtest: drop fresh database")
		}
	})

	parsed.Path = "/" + databaseName
	parsed.RawPath = ""
	return config.NewDSN(parsed.String())
}
