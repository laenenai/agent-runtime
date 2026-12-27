package postgres

import (
	"context"
	"embed"
	"io/fs"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"
	"github.com/pressly/goose/v3/lock"
)

// migrationFiles contains every forward and rollback migration in the binary.
//
//go:embed migrations/*.sql
var migrationFiles embed.FS

// Migrate applies all forward migrations using a Postgres session advisory
// lock so concurrent starters cannot apply the same migration twice.
func (s *Store) Migrate(ctx context.Context) error {
	sqlDB := stdlib.OpenDBFromPool(s.pool)
	locker, err := lock.NewPostgresSessionLocker()
	if err != nil {
		_ = sqlDB.Close()
		return unavailable("configure migration lock")
	}
	migrationRoot, err := fs.Sub(migrationFiles, "migrations")
	if err != nil {
		_ = sqlDB.Close()
		return unavailable("locate migrations")
	}
	provider, err := goose.NewProvider(
		goose.DialectPostgres,
		sqlDB,
		migrationRoot,
		goose.WithSessionLocker(locker),
	)
	if err != nil {
		_ = sqlDB.Close()
		return unavailable("configure migrations")
	}
	_, migrateErr := provider.Up(ctx)
	providerCloseErr := provider.Close()
	dbCloseErr := sqlDB.Close()
	if migrateErr != nil || providerCloseErr != nil || dbCloseErr != nil {
		return unavailable("apply migrations")
	}
	return nil
}
