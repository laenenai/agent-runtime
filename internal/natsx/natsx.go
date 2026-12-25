// Package natsx holds the NATS topology shared by every agent-runtime
// process: identifier validation, the JetStream streams and buckets, and the
// per-tenant workspace object stores.
//
// Invariant: any identifier that becomes part of a subject, stream, bucket or
// key passes ValidID first. NATS gives '.', '*' and '>' meaning inside a
// subject, so an unvalidated tenant or run ID could address another tenant's
// subjects; ValidID admits only [A-Za-z0-9_-], 1 to 64 characters.
package natsx

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"regexp"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
)

// Stream, subject and bucket names. Change them only together with every
// consumer: they are a wire contract between processes.
const (
	StreamRunEvents       = "RUN_EVENTS"
	StreamSandboxSessions = "SANDBOX_SESSIONS"
	StreamSandboxResults  = "SANDBOX_RESULTS"
	StreamAuditEvents     = "AUDIT_EVENTS"
	KVSandboxNodes        = "sandbox_nodes"
	KVControls            = "controls"
	// KVAppCancels holds the runtime's own app cancel records
	// (appcancel.<tenant key>.<thread>.<mjti>), apart from controls, which
	// only the API gateway writes.
	KVAppCancels       = "app_cancels"
	KVThreadEnds       = "threadends"
	KVIssuers          = "issuers"
	KVModelCatalog     = "model_catalog"
	KVWatchLeases      = "watch-leases"
	KVToolProviders    = "tool_providers"
	KVWorkspaceStaging = "workspace_staging"

	// SandboxConsumer is the single durable pull consumer over
	// SANDBOX_SESSIONS that every sandbox node shares. The runtime creates it
	// at startup so a node never needs to create or update a consumer.
	SandboxConsumer = "sandboxd"

	subjectRunEvents      = "run.*.events"
	subjectSandboxCreate  = "sandbox.sessions.create"
	subjectSandboxResults = "sandbox.results.>"
	subjectAudit          = "audit.>"
	workspaceBucketPrefix = "ws-"
	stagingBucketPrefix   = "stage-"

	// runEventsMaxAge keeps a run's events for the max_run_seconds ceiling
	// (604,800 s) plus one day of margin: 8 days (contract §17). WatchRun
	// answers events_expired for anything older.
	runEventsMaxAge       = (604800 + 86400) * time.Second
	runEventsDuplicates   = 24 * time.Hour
	sandboxResultsMaxAge  = time.Hour
	sandboxNodesTTL       = 30 * time.Second
	defaultAuditRetention = 720 * time.Hour
	auditDuplicates       = 24 * time.Hour
	defaultSandboxAckWait = 2 * time.Minute
)

// WatchLeaseTTL is how long a WatchRun lease lives without a heartbeat
// refresh. A gateway heartbeat renews it while the stream is open; a crashed
// stream's lease expires after this bound.
const WatchLeaseTTL = 15 * time.Second

// Options describes one process's NATS connection. The URL is required; CA,
// user and password or a creds file are optional so the same code runs against
// a TLS development server, a local unauthenticated server in tests, and a
// production server with per-identity JWT credentials.
type Options struct {
	URL           string
	Name          string
	CAFile        string
	User          string
	Password      string
	CredsFile     string
	RetryOnFailed bool
}

// Connect centralises every process's NATS client options: a name for server
// logs, TLS rooted at CAFile, and either a credentials file or a dev
// user/password. A CAFile turns on TLS (nats.RootCAs does), so a process
// configured with the dev CA cannot silently fall back to plaintext.
func Connect(opts Options) (*nats.Conn, error) {
	if opts.URL == "" {
		return nil, errors.New("natsx: NATS URL is required")
	}
	// Inbox isolation is part of the identity boundary: a client may subscribe
	// only to its own _INBOX.<identity>.> tree, never the shared _INBOX.>.
	// The NATS user is the identity when there is one; a creds-file client
	// uses its configured process name.
	identity := opts.User
	if identity == "" {
		identity = opts.Name
	}
	if identity == "" {
		var random [8]byte
		if _, err := rand.Read(random[:]); err != nil {
			return nil, fmt.Errorf("natsx: inbox identity: %w", err)
		}
		identity = "client-" + hex.EncodeToString(random[:])
	}
	if !ValidID(identity) {
		return nil, fmt.Errorf("natsx: inbox identity %q: %w", identity, ErrInvalidID)
	}
	nopts := []nats.Option{
		nats.Name(opts.Name),
		nats.Timeout(10 * time.Second),
		nats.MaxReconnects(-1),
		nats.CustomInboxPrefix("_INBOX." + identity),
		// Make a denied subscription visible on NextMsg rather than only in
		// the connection's LastError. A subject boundary that fails open is a
		// security bug, and the permission tests assert this explicitly.
		nats.PermissionErrOnSubscribe(true),
	}
	switch {
	case opts.CredsFile != "":
		nopts = append(nopts, nats.UserCredentials(opts.CredsFile))
	case opts.User != "" || opts.Password != "":
		nopts = append(nopts, nats.UserInfo(opts.User, opts.Password))
	}
	if opts.CAFile != "" {
		nopts = append(nopts, nats.RootCAs(opts.CAFile))
	}
	if opts.RetryOnFailed {
		nopts = append(nopts, nats.RetryOnFailedConnect(true))
	}
	nc, err := nats.Connect(opts.URL, nopts...)
	if err != nil {
		return nil, fmt.Errorf("natsx: connect: %w", err)
	}
	return nc, nil
}

// ErrInvalidID is returned when an identifier fails ValidID.
var ErrInvalidID = errors.New("natsx: invalid identifier")

var idPattern = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)

// ValidID reports whether s is safe to embed in a subject, stream, bucket or
// key name.
func ValidID(s string) bool { return idPattern.MatchString(s) }

// EnsureStreams creates or updates every stream and KV bucket the runtime
// uses. It is idempotent; replicas is 1 in tests and development and 3 in
// production.
func EnsureStreams(ctx context.Context, js jetstream.JetStream, replicas int) error {
	auditAge, err := auditRetention()
	if err != nil {
		return err
	}
	streams := []jetstream.StreamConfig{
		{
			Name:       StreamRunEvents,
			Subjects:   []string{subjectRunEvents},
			MaxAge:     runEventsMaxAge,
			Duplicates: runEventsDuplicates,
			Storage:    jetstream.FileStorage,
			Replicas:   replicas,
			Retention:  jetstream.LimitsPolicy,
		},
		{
			Name:      StreamSandboxSessions,
			Subjects:  []string{subjectSandboxCreate},
			Storage:   jetstream.FileStorage,
			Replicas:  replicas,
			Retention: jetstream.WorkQueuePolicy,
		},
		{
			Name:      StreamSandboxResults,
			Subjects:  []string{subjectSandboxResults},
			MaxAge:    sandboxResultsMaxAge,
			Storage:   jetstream.FileStorage,
			Replicas:  replicas,
			Retention: jetstream.LimitsPolicy,
		},
		{
			Name:       StreamAuditEvents,
			Subjects:   []string{subjectAudit},
			MaxAge:     auditAge,
			Duplicates: auditDuplicates,
			Storage:    jetstream.FileStorage,
			Replicas:   replicas,
			Retention:  jetstream.LimitsPolicy,
		},
	}
	for _, cfg := range streams {
		if _, err := js.CreateOrUpdateStream(ctx, cfg); err != nil {
			return fmt.Errorf("natsx: ensure stream %s: %w", cfg.Name, err)
		}
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   KVSandboxNodes,
		TTL:      sandboxNodesTTL,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	}); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVSandboxNodes, err)
	}
	// controls holds the operator's kill switches. History keeps the last 10
	// values per key for forensics; the bucket itself never expires, because a
	// switch stays in force until someone removes or replaces it. The runtime
	// only creates it when it is missing: it may not update, purge or delete
	// the stream (see createKVIfMissing).
	if err := createKVIfMissing(ctx, js, jetstream.KeyValueConfig{
		Bucket:   KVControls,
		History:  10,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	}); err != nil {
		return err
	}
	// app_cancels holds the cancel_run records the runtime's AppControl/Cancel
	// writes. It is its own bucket so the runtime never needs write access to
	// controls; history matches controls for the CAS and forensics.
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   KVAppCancels,
		History:  10,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	}); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVAppCancels, err)
	}
	// threadends holds permanent end_thread tombstones. See
	// ThreadEndsStreamConfig for why it is created as a stream.
	if _, err := js.CreateOrUpdateStream(ctx, ThreadEndsStreamConfig(replicas)); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVThreadEnds, err)
	}
	// issuers holds the operator-managed issuer registry. Like controls, it
	// is only created when missing.
	if err := EnsureIssuersBucket(ctx, js, replicas); err != nil {
		return err
	}
	// tool_providers holds the operator-managed provider records. Only artctl
	// writes it; every toolgw node watches it. History 5 keeps the last five
	// values per provider for forensics.
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   KVToolProviders,
		History:  5,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	}); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVToolProviders, err)
	}
	// model_catalog holds one deployment-wide document under "current",
	// written by the runtime and read by the gateway. History 1 keeps only the
	// current snapshot; staleness is judged from the document's updated_at.
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   KVModelCatalog,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	}); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVModelCatalog, err)
	}
	// watch-leases holds one short-lived lease per run: the current WatchRun
	// stream's random id. A new stream overwrites it (newest wins); the old
	// stream watches the key and closes. History 1 keeps only the current id.
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   KVWatchLeases,
		TTL:      WatchLeaseTTL,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	}); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVWatchLeases, err)
	}
	// workspace_staging contains runtime-owned usage, reference and GC fence
	// records. Its per-record TTL outlives both workspace retention and the stale
	// finalize-fence grace, so records left by expired objects or failed cleanup
	// cannot accumulate permanently. CAS closes concurrent updates.
	if err := EnsureWorkspaceStaging(ctx, js, replicas); err != nil {
		return err
	}
	// The node identities may only fetch from this consumer, not create it.
	// The runtime owns its lifecycle so a compromised node cannot redefine the
	// work queue or its acknowledgement window.
	if err := EnsureSandboxConsumer(ctx, js, defaultSandboxAckWait); err != nil {
		return err
	}
	return nil
}

// EnsureWorkspaceStaging creates or updates the workspace staging registry:
// the runtime-owned usage, reference and GC fence records behind staged
// finalization (see the staging design in sealed.go and staging.go). It is
// what the runtime's startup ensures, so a process that measures or exercises
// staged finalization against an existing NATS can rely on the same bucket
// shape the runtime itself would have left, instead of a private one.
//
// The bucket's per-record TTL outlives both workspace retention and the
// finalize-fence grace, so records left by expired objects or failed cleanup
// cannot accumulate permanently. Creation is idempotent: an existing bucket
// with this configuration is left as it is.
func EnsureWorkspaceStaging(ctx context.Context, js jetstream.JetStream, replicas int) error {
	workspaceTTL, err := WorkspaceTTLFromEnv()
	if err != nil {
		return err
	}
	stagingLimits, err := StagingLimitsFromEnv()
	if err != nil {
		return err
	}
	if _, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket: KVWorkspaceStaging, TTL: workspaceTTL + stagingLimits.GracePeriod + time.Hour + 24*time.Hour,
		History: 1, Storage: jetstream.FileStorage, Replicas: replicas,
	}); err != nil {
		return fmt.Errorf("natsx: ensure kv %s: %w", KVWorkspaceStaging, err)
	}
	return nil
}

// ThreadEndsStreamConfig is the stream behind the threadends KV bucket. It
// holds permanent end_thread tombstones, keyed by issuer key and derived thread
// id. They never expire and carry no tenant data, so the bucket has no MaxAge
// and keeps one value per key (§12.6).
//
// It is the configuration jetstream.CreateKeyValue would build, except that
// direct get is off: a direct get may be answered by a replica that has not
// yet seen a just-written tombstone, and an Ended check must never read stale.
// KeyValueConfig cannot turn direct get off, and CreateOrUpdateKeyValue would
// turn it back on, so the bucket is ensured as a stream. A KV handle bound to
// it with js.KeyValue then reads through the stream leader.
func ThreadEndsStreamConfig(replicas int) jetstream.StreamConfig {
	if replicas <= 0 {
		replicas = 1
	}
	return jetstream.StreamConfig{
		Name:              "KV_" + KVThreadEnds,
		Subjects:          []string{"$KV." + KVThreadEnds + ".>"},
		MaxMsgsPerSubject: 1,
		MaxBytes:          -1,
		MaxMsgSize:        -1,
		MaxMsgs:           -1,
		MaxConsumers:      -1,
		Storage:           jetstream.FileStorage,
		Replicas:          replicas,
		AllowRollup:       true,
		DenyDelete:        true,
		Duplicates:        2 * time.Minute,
		AllowDirect:       false,
		Discard:           jetstream.DiscardNew,
	}
}

// EnsureSandboxConsumer creates or updates the durable SANDBOX_SESSIONS
// consumer every node shares. Only the core identity calls it; nodes look the
// consumer up by name.
func EnsureSandboxConsumer(ctx context.Context, js jetstream.JetStream, ackWait time.Duration) error {
	if ackWait <= 0 {
		return errors.New("natsx: sandbox consumer ack wait must be positive")
	}
	if _, err := js.CreateOrUpdateConsumer(ctx, StreamSandboxSessions, jetstream.ConsumerConfig{
		Durable:       SandboxConsumer,
		AckPolicy:     jetstream.AckExplicitPolicy,
		DeliverPolicy: jetstream.DeliverAllPolicy,
		AckWait:       ackWait,
	}); err != nil {
		return fmt.Errorf("natsx: ensure consumer %s: %w", SandboxConsumer, err)
	}
	return nil
}

// auditRetention reads AUDIT_RETENTION, defaulting to thirty days. A malformed
// or non-positive value is an error rather than a silent fallback: a shorter
// audit trail than the operator intended is a compliance failure.
func auditRetention() (time.Duration, error) {
	raw := os.Getenv("AUDIT_RETENTION")
	if raw == "" {
		return defaultAuditRetention, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("natsx: AUDIT_RETENTION: %w", err)
	}
	if d <= 0 {
		return 0, errors.New("natsx: AUDIT_RETENTION must be positive")
	}
	return d, nil
}

// The tenant's workspace object store is in sealed.go: WorkspaceBucket returns
// an encrypting *SealedStore, because a plaintext workspace is not a state this
// package offers.

// ArtifactKey is where a run's exported file lives in the tenant's workspace
// bucket: artifacts/<thread>/<run>/<path>. The path is already normalised by
// the caller; this function only joins.
func ArtifactKey(threadID, runID, artifactPath string) string {
	return "artifacts/" + threadID + "/" + runID + "/" + artifactPath
}

// createKVIfMissing creates a bucket that the caller may create but never
// manage. The runtime's NATS identity is denied STREAM.UPDATE, PURGE, DELETE
// and MSG.DELETE on the controls and issuers streams, so a kill switch or an
// issuer entry can never be wiped through it. An existing bucket is left as
// it is, even when its configuration differs from cfg: changing it is an
// operator's job with an identity allowed to update the stream.
func createKVIfMissing(ctx context.Context, js jetstream.JetStream, cfg jetstream.KeyValueConfig) error {
	if _, err := js.KeyValue(ctx, cfg.Bucket); err == nil {
		return nil
	} else if !errors.Is(err, jetstream.ErrBucketNotFound) {
		return fmt.Errorf("natsx: ensure kv %s: %w", cfg.Bucket, err)
	}
	_, err := js.CreateKeyValue(ctx, cfg)
	if err == nil || errors.Is(err, jetstream.ErrBucketExists) {
		return nil
	}
	return fmt.Errorf("natsx: ensure kv %s: %w", cfg.Bucket, err)
}

// EnsureIssuersBucket creates the issuer registry bucket when it is missing.
// Only artctl writes it; every node watches it. History 1 keeps just the
// current entry per key. artctl calls it before it applies the registry, so
// the registry can be in place before the runtime, which refuses to start
// without one, comes up.
func EnsureIssuersBucket(ctx context.Context, js jetstream.JetStream, replicas int) error {
	return createKVIfMissing(ctx, js, jetstream.KeyValueConfig{
		Bucket:   KVIssuers,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: replicas,
	})
}
