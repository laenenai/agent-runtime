package postgres

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/stdlib"
	"github.com/pressly/goose/v3"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	apphostconfig "github.com/laenenai/agent-runtime/apphost/config"
	"github.com/laenenai/agent-runtime/apphost/domain"
	"github.com/laenenai/agent-runtime/apphost/store"
	"github.com/laenenai/agent-runtime/apphost/store/postgres/pgtest"
	"github.com/laenenai/agent-runtime/apphost/store/storetest"
)

var (
	testIssuer   = domain.Issuer("https://a.example")
	testTenant   = domain.Tenant("tenant-a")
	testName     = domain.QualifiedName("org/x")
	testHash     = domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	testTime     = time.Date(2026, 12, 27, 2, 0, 0, 0, time.UTC)
	testPolicy   = domain.Policy{MaxClassification: domain.Label{Level: domain.LevelPublic}, Tools: []string{}}
	testRunState = domain.RunState{Label: domain.Label{Level: domain.LevelPublic}, Model: domain.ModelPublic}
)

func TestPostgresStoreConforms(t *testing.T) {
	storetestRun(t)
}

func TestConfigNoSecretLeaksInAnyRendering(t *testing.T) {
	material := []byte("postgres://user:postgres-config-canary@db.invalid/private")
	cfg := Config{DSN: apphostconfig.NewDSN(string(material))}
	apphosttest.NoSecretLeaksInAnyRendering(t, cfg, material)
	apphosttest.RendersOnlyARedactionMarker(t, cfg)
}

func TestParsePoolConfigHonoursPGSSLROOTCERT(t *testing.T) {
	certPEM, _, _ := apphosttest.NewCert(t, "192.168.10.244")
	caPath := filepath.Join(t.TempDir(), "ca.crt")
	if err := os.WriteFile(caPath, certPEM, 0o600); err != nil {
		t.Fatalf("write test Postgres CA: %v", err)
	}
	t.Setenv("PGSSLROOTCERT", caPath)
	poolConfig, err := parsePoolConfig(Config{DSN: apphostconfig.NewDSN(
		"postgres://apphost:test-password@192.168.10.244:5432/apphost?sslmode=verify-full",
	)})
	if err != nil {
		t.Fatalf("parsePoolConfig: %v", err)
	}
	if poolConfig.ConnConfig.TLSConfig == nil || poolConfig.ConnConfig.TLSConfig.RootCAs == nil {
		t.Fatal("PGSSLROOTCERT did not populate the pgx TLS RootCAs")
	}
}

func TestMigrationsApplyForwardOnFreshDatabase(t *testing.T) {
	s := openTestStore(t, false)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("Migrate: %v", err)
	}
	assertMigrationVersion(t, s, 4)
	for _, table := range []string{
		"apphost_skills", "apphost_skill_versions", "apphost_publisher_keys",
		"apphost_stops", "apphost_admin_audit", "apphost_delivery_audit",
	} {
		var present bool
		if err := s.pool.QueryRow(t.Context(), "SELECT to_regclass($1) IS NOT NULL", table).Scan(&present); err != nil {
			t.Fatal("inspect migrated table")
		}
		if !present {
			t.Errorf("migration did not create %s", table)
		}
	}
}

func TestMigrateTwiceIsNoop(t *testing.T) {
	s := openTestStore(t, true)
	if err := s.Migrate(t.Context()); err != nil {
		t.Fatalf("second Migrate: %v", err)
	}
	assertMigrationVersion(t, s, 4)
}

func TestMigrateConcurrent(t *testing.T) {
	s := openTestStore(t, false)
	errs := make(chan error, 2)
	for range 2 {
		go func() {
			errs <- s.Migrate(t.Context())
		}()
	}
	for range 2 {
		if err := <-errs; err != nil {
			t.Errorf("concurrent Migrate: %v", err)
		}
	}
	assertMigrationVersion(t, s, 4)
}

func TestEveryQueryFiltersByIssuer(t *testing.T) {
	files, err := filepath.Glob("queries/*.sql")
	if err != nil || len(files) == 0 {
		t.Fatal("find apphost SQL queries")
	}
	insert := regexp.MustCompile(`(?is)\bINSERT\s+INTO\s+(?:\w+\.)?apphost_\w+\s*\(([^)]*)\)`)
	operation := regexp.MustCompile(`(?is)\b(SELECT|UPDATE|DELETE)\b`)
	filter := regexp.MustCompile(`(?is)\b(?:WHERE|JOIN)\b(.*)$`)
	issuer := regexp.MustCompile(`(?i)\bissuer\b`)
	for _, file := range files {
		raw, err := os.ReadFile(file) //nolint:gosec // The path comes from this package's fixed query directory.
		if err != nil {
			t.Fatal("read SQL query")
		}
		withoutComments := regexp.MustCompile(`(?m)^\s*--.*$`).ReplaceAllString(string(raw), "")
		for _, statement := range strings.Split(withoutComments, ";") {
			if !strings.Contains(statement, "apphost_") {
				continue
			}
			if columns := insert.FindStringSubmatch(statement); len(columns) == 2 {
				if !issuer.MatchString(columns[1]) {
					t.Errorf("%s: INSERT omits issuer", filepath.Base(file))
				}
				continue
			}
			if !operation.MatchString(statement) {
				continue
			}
			conditions := filter.FindStringSubmatch(statement)
			if len(conditions) != 2 || !issuer.MatchString(conditions[1]) {
				t.Errorf("%s: statement lacks issuer in WHERE or JOIN", filepath.Base(file))
			}
		}
	}
}

func TestSearchUsesGinIndex(t *testing.T) {
	s := openTestStore(t, true)
	createTestVersion(t, s)
	if _, err := s.Approve(t.Context(), testIssuer, testTenant, testName, testHash, testPolicy, "approver", testTime, false); err != nil {
		t.Fatalf("Approve: %v", err)
	}
	if _, err := s.pool.Exec(t.Context(), `
		INSERT INTO apphost_skills (issuer, tenant, name, level, created_at)
		SELECT $1, $2, 'org/plan-' || g, 'org', $3 FROM generate_series(1, 1000) AS g`,
		testIssuer, testTenant, testTime); err != nil {
		t.Fatal("populate search-plan skills")
	}
	if _, err := s.pool.Exec(t.Context(), `
		INSERT INTO apphost_skill_versions (
			issuer, tenant, name, hash, state, description, skill_md, blob_key, size_bytes,
			published_by, publisher_key_id, signature, published_at,
			max_level, max_compartments, tools, requires_local_model,
			approved_by, approved_at, decided_by, decided_at
		)
		SELECT $1, $2, 'org/plan-' || g, 'sha256:' || md5(g::text) || md5(g::text),
			'approved', '', 'body', 'bundle', 1, 'publisher', '', decode(repeat('00', 64), 'hex'), $3,
			0, '{}'::text[], '{}'::text[], false, 'approver', $3, 'approver', $3
		FROM generate_series(1, 1000) AS g`,
		testIssuer, testTenant, testTime); err != nil {
		t.Fatal("populate approved search-plan versions")
	}
	if _, err := s.pool.Exec(t.Context(), "ANALYZE apphost_skill_versions"); err != nil {
		t.Fatal("analyze search-plan versions")
	}
	conn, err := s.pool.Acquire(t.Context())
	if err != nil {
		t.Fatal("acquire connection for EXPLAIN")
	}
	defer conn.Release()
	if _, err := conn.Exec(t.Context(), "SET enable_seqscan = off"); err != nil {
		t.Fatal("disable sequential scans")
	}
	query, names := loadSQLCQuery(t, "SearchVersions")
	args := make([]any, 0, len(names))
	for _, name := range names {
		switch name {
		case "issuer":
			args = append(args, string(testIssuer))
		case "tenant":
			args = append(args, string(testTenant))
		case "space", "sub":
			args = append(args, "")
		case "now":
			args = append(args, testTime)
		case "run_level":
			args = append(args, int16(domain.LevelPublic))
		case "run_compartments":
			args = append(args, []string{})
		case "run_model":
			args = append(args, int(testRunState.Model))
		case "query":
			args = append(args, "body")
		default:
			t.Fatalf("unexpected search parameter %s", name)
		}
	}
	rows, err := conn.Query(t.Context(), "EXPLAIN "+query, args...)
	if err != nil {
		t.Fatal("explain search query")
	}
	defer rows.Close()
	var plan strings.Builder
	for rows.Next() {
		var line string
		if err := rows.Scan(&line); err != nil {
			t.Fatal("scan search plan")
		}
		plan.WriteString(line)
		plan.WriteByte('\n')
	}
	if err := rows.Err(); err != nil {
		t.Fatal("read search plan")
	}
	if !strings.Contains(plan.String(), "apphost_versions_search") {
		t.Fatal("search plan does not use apphost_versions_search")
	}
}

func TestCheckConstraintRefusesApprovedWithoutPolicy(t *testing.T) {
	s := openTestStore(t, true)
	createTestVersion(t, s)
	_, err := s.pool.Exec(t.Context(), `
		UPDATE apphost_skill_versions SET state = 'approved'
		WHERE issuer = $1 AND tenant = $2 AND name = $3 AND hash = $4`,
		testIssuer, testTenant, testName, testHash)
	if err == nil {
		t.Fatal("database approved a version without a policy")
	}
}

func storetestRun(t *testing.T) {
	t.Helper()
	storetest.RunStoreSuite(t, func(t *testing.T) store.Store {
		return openTestStore(t, true)
	})
}

func openTestStore(t *testing.T, migrate bool) *Store {
	t.Helper()
	s, err := Open(t.Context(), Config{DSN: pgtest.New(t)})
	if err != nil {
		t.Fatalf("Open: %v", err)
	}
	t.Cleanup(s.Close)
	if migrate {
		if err := s.Migrate(t.Context()); err != nil {
			t.Fatalf("Migrate: %v", err)
		}
	}
	return s
}

func createTestVersion(t *testing.T, s *Store) {
	t.Helper()
	_, created, err := s.CreateVersion(t.Context(), store.NewVersion{
		Issuer: testIssuer, Tenant: testTenant, Name: testName, Hash: testHash,
		SkillMD: "body", BlobKey: "bundle", SizeBytes: 1, Signature: make([]byte, 64),
		PublishedBy: "publisher", PublishedAt: testTime,
	})
	if err != nil || !created {
		t.Fatalf("CreateVersion created=%v: %v", created, err)
	}
}

func assertMigrationVersion(t *testing.T, s *Store, want int64) {
	t.Helper()
	sqlDB := stdlib.OpenDBFromPool(s.pool)
	provider, err := goose.NewProvider(goose.DialectPostgres, sqlDB, os.DirFS("migrations"))
	if err != nil {
		_ = sqlDB.Close()
		t.Fatal("create migration reader")
	}
	got, err := provider.GetDBVersion(t.Context())
	closeErr := provider.Close()
	dbCloseErr := sqlDB.Close()
	if err != nil || closeErr != nil || dbCloseErr != nil {
		t.Fatal("read migration version")
	}
	if got != want {
		t.Errorf("migration version = %d, want %d", got, want)
	}
}

func loadSQLCQuery(t *testing.T, name string) (string, []string) {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("queries", "delivery.sql")) //nolint:gosec // Fixed package-local query file.
	if err != nil {
		t.Fatal("read search query")
	}
	marker := "-- name: " + name + " :many"
	_, remainder, found := strings.Cut(string(raw), marker)
	if !found {
		t.Fatal("find search query")
	}
	query, _, _ := strings.Cut(remainder, "\n-- name:")
	query, _, _ = strings.Cut(query, ";")
	argument := regexp.MustCompile(`sqlc\.arg\(([a-z_][a-z0-9_]*)\)`)
	positions := map[string]int{}
	names := make([]string, 0)
	query = argument.ReplaceAllStringFunc(query, func(rawArg string) string {
		matches := argument.FindStringSubmatch(rawArg)
		name := matches[1]
		position, ok := positions[name]
		if !ok {
			names = append(names, name)
			position = len(names)
			positions[name] = position
		}
		return "$" + strconv.Itoa(position)
	})
	return strings.TrimSpace(query), names
}
