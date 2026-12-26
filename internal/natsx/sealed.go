package natsx

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/baoauth"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/keyring/keymanager/openbaotransit"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// The workspace object store holds uploads, thread archives, full tool outputs
// and exports: everything a run reads, writes or leaves behind. It is
// temporary storage, but it is not public storage — a run's files routinely
// contain the user's documents and model output — so it is envelope-encrypted
// per thread.
//
// The shape follows the design's three key levels: the tenant's key encryption
// key lives in OpenBao (never in this process), a data encryption key is minted
// per thread, and every object is sealed with it by internal/seal under an
// address of tenant/thread/name (the name enters as a digest; see
// sealedAddress). Seal's additional authenticated data is what makes a
// relocation fail closed: an object copied to another key, thread or tenant —
// by a bug or by anyone with object-store write access — does not decrypt into
// the wrong answer, it fails to decrypt at all.
//
// The wrapped DEK is stored in each object's metadata, so an object is
// self-describing and readable by any core replica. A per-thread marker object
// (threads/<thread>/dek) records the thread's current wrapped DEK so two core
// processes that write the same thread — the API gateway staging an upload and
// the runtime starting the sandbox — agree on one key instead of minting two.
//
// The unwrap step stays in the core. A sandbox node has no key manager and no
// access to the tenant's KEK: it receives the plaintext DEK for the threads it
// was assigned in the CreateMsg and in the commands that may write to the
// workspace, keeps it in memory for the session's lifetime and destroys it when
// the session dies. Two bindings keep that from widening: seal's address ties
// the ciphertext to tenant/thread/name, and the wrapped record's KEK and key
// identifiers tie the DEK to the same tenant and thread before any unwrap.
//
// No error and no log line in this file contains key material, plaintext or a
// wrapped record; identifiers and lengths are not secrets.

// DefaultWorkspaceTTL is how long a workspace object lives when WORKSPACE_TTL
// is not set. It must be at least SANDBOX_MAX_LIFETIME so an archive outlives
// the sandbox it came from; cmd/runtime enforces that at startup.
const DefaultWorkspaceTTL = 24 * time.Hour

const (
	// workspaceKeyObject is where a thread's wrapped DEK is recorded. The
	// object has no content: its metadata is the record, and it exists so
	// every core process converges on one DEK per thread.
	workspaceKeyObject = "threads/%s/dek"

	// metadataWrappedDEK and metadataPlaintextSize are the object metadata
	// keys this store owns. Object names themselves are IDs only.
	metadataWrappedDEK          = "ar-wrapped-dek"
	metadataPlaintextSize       = "ar-plaintext-bytes"
	metadataStaged              = "ar-staged"
	metadataStagedSource        = "ar-staged-source"
	metadataRetiredNUID         = "ar-retired-nuid"
	metadataRetiredStagedSource = "ar-retired-staged-source"

	// maxObjectNameBytes bounds an object key. It is generous for the
	// deepest artifact path the API accepts and keeps a bad name from
	// reaching the object store's chunk subjects.
	maxObjectNameBytes = 1024

	// workspaceKEKPrefix names a tenant's KEK: "agent-runtime-<tenant key>".
	// OpenBao's transit adapter prefixes the backend key name with "kek-",
	// so the transit key an operator sees is "kek-agent-runtime-<tenant key>".
	workspaceKEKPrefix = "agent-runtime-"
)

// Workspace errors. They carry no key material and never say which part of a
// record failed to authenticate.
var (
	// ErrTenantMismatch is returned when a caller addresses a workspace other
	// than the one this store was opened for.
	ErrTenantMismatch = errors.New("natsx: workspace store belongs to another tenant")
	// ErrThreadMismatch is returned when a node-side store is asked for a
	// thread other than the one whose key it holds.
	ErrThreadMismatch = errors.New("natsx: workspace key belongs to another thread")
	// ErrInvalidObjectName is returned for an object key that is absolute,
	// empty, over-long or contains an empty, "." or ".." segment.
	ErrInvalidObjectName = errors.New("natsx: invalid workspace object name")
	// ErrKeyManagerRequired is returned when a core-side operation needs to
	// wrap or unwrap a DEK and no key manager was configured.
	ErrKeyManagerRequired = errors.New("natsx: workspace encryption requires a key manager")
	// ErrNoWorkspaceKey is returned for an object with no wrapped DEK in its
	// metadata. It is the fail-closed answer for an object written before
	// this store existed or by something that bypassed it.
	ErrNoWorkspaceKey = errors.New("natsx: workspace key is missing")
	// ErrWorkspaceKeyMismatch is returned for a wrapped DEK that names another
	// tenant's KEK or another thread.
	ErrWorkspaceKeyMismatch = errors.New("natsx: wrapped workspace key does not match its tenant and thread")
)

// ObjectInfo describes one workspace object. Size is the plaintext size when
// the object records it, which is what a download reports to its client.
type ObjectInfo struct {
	Name    string
	Size    int64
	ModTime time.Time
	// Staged is non-nil only for a node-side Put. The runtime validates it
	// before any metadata or current pointer becomes visible.
	Staged *StagedObject
}

// SealedStore is a tenant's workspace object store with per-thread envelope
// encryption. A core-side store holds a key manager and unwraps; a node-side
// store is derived with WithSessionKey and uses only the DEK it was given.
//
// It is safe for concurrent use.
type SealedStore struct {
	js            jetstream.JetStream
	store         jetstream.ObjectStore
	stagingStore  jetstream.ObjectStore
	bucket        string
	stagingBucket string
	tenant        tenancy.Key

	// km is nil on a node, which has no path to the tenant's KEK.
	km keyring.KeyManager

	// thread, generation, dek and wrapped are set only on a node-side view.
	thread     string
	generation string
	dek        keyring.DEK
	wrapped    keyring.WrappedDEK
	staging    StagingLimits

	mu   sync.Mutex
	keys map[string]threadKey
}

// threadKey is one thread's DEK and the wrapped record it came from. The
// wrapped record is what every object written with that DEK records.
type threadKey struct {
	dek     keyring.DEK
	wrapped keyring.WrappedDEK
}

// WorkspaceBucket returns the tenant's temporary object store
// ("ws-<tenant key>"), creating it on first use with WORKSPACE_TTL. km is
// required for the core processes that write and read workspace objects; a
// sandbox node passes nil and derives a per-session view with WithSessionKey.
//
// A zero key is refused: it is not an address, and a bucket named "ws-" would
// be shared by every caller that failed to derive one.
//
// The bucket's TTL is applied on every core-side open, so a changed
// WORKSPACE_TTL takes effect without recreating the bucket. A node only opens
// an existing bucket: it has no permission to create or update streams, and a
// missing bucket is an error rather than a quietly unencrypted workspace.
func WorkspaceBucket(ctx context.Context, js jetstream.JetStream, k tenancy.Key, km keyring.KeyManager) (*SealedStore, error) {
	if k.IsZero() || !ValidID(k.String()) || strings.HasPrefix(k.String(), stagingBucketPrefix) {
		return nil, fmt.Errorf("natsx: workspace bucket: tenant key: %w", ErrInvalidID)
	}
	name := workspaceBucketPrefix + k.String()
	var store jetstream.ObjectStore
	var err error
	limits, err := StagingLimitsFromEnv()
	if err != nil {
		return nil, err
	}
	stagingName := stagingBucketPrefix + k.String()
	var stagingStore jetstream.ObjectStore
	if km != nil {
		// The core owns both buckets' lifecycles and independent disk ceilings.
		ttl, terr := WorkspaceTTLFromEnv()
		if terr != nil {
			return nil, terr
		}
		maxBytes, terr := WorkspaceMaxBytesFromEnv()
		if terr != nil {
			return nil, terr
		}
		store, err = js.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{
			Bucket:   name,
			TTL:      ttl,
			MaxBytes: maxBytes,
			Storage:  jetstream.FileStorage,
		})
		if err == nil {
			stageMaxBytes, stageErr := StagingBucketMaxBytesFromEnv()
			if stageErr != nil {
				return nil, stageErr
			}
			stagingStore, err = js.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{
				Bucket: stagingName, MaxBytes: stageMaxBytes, Storage: jetstream.FileStorage,
			})
		}
	} else {
		// Nodes read finalized objects but can publish only to the separate
		// runtime-created staging bucket.
		store, err = js.ObjectStore(ctx, name)
		if err == nil {
			stagingStore, err = js.ObjectStore(ctx, stagingName)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("natsx: open workspace or staging bucket: %w", err)
	}
	return &SealedStore{
		js: js, store: store, stagingStore: stagingStore, bucket: name,
		stagingBucket: stagingName, tenant: k, km: km, staging: limits, keys: make(map[string]threadKey),
	}, nil
}

// IsWorkspaceBucket reports whether name is a tenant's workspace object
// store, as WorkspaceBucket names it.
func IsWorkspaceBucket(name string) bool {
	rest, ok := strings.CutPrefix(name, workspaceBucketPrefix)
	return ok && rest != "" && ValidID(rest) && !strings.HasPrefix(rest, stagingBucketPrefix)
}

// IsStagingBucket reports whether name is a tenant's private chunk staging
// bucket. In particular a stage-prefixed name is never a workspace bucket.
func IsStagingBucket(name string) bool {
	rest, ok := strings.CutPrefix(name, stagingBucketPrefix)
	return ok && rest != "" && ValidID(rest)
}

// WithThreadKey returns a thread-key view of the store that encrypts and
// decrypts with one thread's plaintext DEK, as delivered in a CreateMsg. It
// fails closed for a key that does not belong to this tenant and thread, so a
// message cannot widen a node beyond the thread it was assigned.
func (s *SealedStore) WithThreadKey(thread string, dek keyring.DEK, wrapped keyring.WrappedDEK) (*SealedStore, error) {
	if err := ValidateThreadKey(s.tenant, thread, dek, wrapped); err != nil {
		return nil, err
	}
	return &SealedStore{
		js: s.js, store: s.store, stagingStore: s.stagingStore, bucket: s.bucket, stagingBucket: s.stagingBucket,
		tenant: s.tenant, thread: thread, dek: dek, wrapped: wrapped, staging: s.staging,
	}, nil
}

// WithSessionKey returns a node-side view whose writes use this session's
// generation in their staging names. The runtime checks the same generation
// before publishing a result's current pointer.
func (s *SealedStore) WithSessionKey(thread, generation string, dek keyring.DEK, wrapped keyring.WrappedDEK) (*SealedStore, error) {
	if !ValidID(generation) {
		return nil, fmt.Errorf("natsx: workspace generation: %w", ErrInvalidID)
	}
	view, err := s.WithThreadKey(thread, dek, wrapped)
	if err != nil {
		return nil, err
	}
	view.generation = generation
	return view, nil
}

// ValidateThreadKey checks that a delivered DEK and its wrapped record belong
// to the tenant and thread they claim. A node has no key manager to ask, so it
// checks the binding the record carries.
func ValidateThreadKey(tenant tenancy.Key, thread string, dek keyring.DEK, wrapped keyring.WrappedDEK) error {
	if tenant.IsZero() || !ValidID(tenant.String()) || !ValidID(thread) {
		return ErrInvalidID
	}
	if err := dek.Validate(); err != nil {
		return fmt.Errorf("natsx: workspace DEK: %w", err)
	}
	return validateWrapped(tenant, thread, wrapped)
}

// WorkspaceKEKID names the key encryption key that wraps a tenant's DEKs. It
// is a keyring record identifier, not a secret. The name is derived from the
// tenant key, so two issuers with the same tenant id never share a KEK. A zero
// key yields "" rather than the bare prefix, which no tenant can own.
func WorkspaceKEKID(k tenancy.Key) keyring.KEKID {
	if k.IsZero() {
		return ""
	}
	return keyring.KEKID(workspaceKEKPrefix + k.String())
}

// ThreadKey returns the thread's current DEK and its wrapped record, minting
// the DEK on first use under the tenant's KEK. Only the core calls it: a node
// receives the result over NATS instead.
//
// The returned DEK is a copy the caller owns; destroying it does not disturb
// the store's cache.
func (s *SealedStore) ThreadKey(ctx context.Context, thread string) (keyring.DEK, keyring.WrappedDEK, error) {
	if !ValidID(thread) {
		return keyring.DEK{}, keyring.WrappedDEK{}, fmt.Errorf("natsx: workspace thread: %w", ErrInvalidID)
	}
	k, err := s.ensureThreadKey(ctx, thread)
	if err != nil {
		return keyring.DEK{}, keyring.WrappedDEK{}, err
	}
	dek, err := keyring.DEKFrom(k.dek.Bytes())
	if err != nil {
		return keyring.DEK{}, keyring.WrappedDEK{}, fmt.Errorf("natsx: copy workspace DEK: %w", err)
	}
	return dek, k.wrapped, nil
}

// Put encrypts r into the tenant's workspace under name, bound to
// tenant/thread/name, and returns the object's information. name is the whole
// object key ("artifacts/<thread>/<run>/<path>", "uploads/...", ...); it is not
// a secret, and it is not what the ciphertext is bound to directly — see
// sealedAddress.
func (s *SealedStore) Put(ctx context.Context, tenant tenancy.Key, thread, name string, r io.Reader) (ObjectInfo, error) {
	if err := s.checkTarget(tenant, thread, name); err != nil {
		return ObjectInfo{}, err
	}
	key, err := s.keyFor(ctx, thread)
	if err != nil {
		return ObjectInfo{}, err
	}
	addr, err := sealedAddress(tenant, thread, name)
	if err != nil {
		return ObjectInfo{}, err
	}
	wrapped, err := encodeWrapped(key.wrapped)
	if err != nil {
		return ObjectInfo{}, err
	}

	pr, pw := io.Pipe()
	var size int64
	encErr := make(chan error, 1)
	go func() {
		w, werr := seal.NewEncryptWriter(pw, key.dek, addr)
		if werr != nil {
			_ = pw.CloseWithError(werr)
			encErr <- werr
			return
		}
		n, cerr := io.Copy(w, r)
		if cerr == nil {
			cerr = w.Close()
		}
		size = n
		_ = pw.CloseWithError(cerr)
		encErr <- cerr
	}()

	meta := jetstream.ObjectMeta{
		Name:     name,
		Metadata: map[string]string{metadataWrappedDEK: wrapped},
	}
	if s.km == nil {
		staged, stageErr := s.stageChunks(ctx, pr)
		if stageErr != nil {
			_ = pr.CloseWithError(stageErr)
			stageErr = errors.Join(stageErr, <-encErr)
			return ObjectInfo{}, fmt.Errorf("natsx: stage workspace chunks: %w", stageErr)
		}
		if err := <-encErr; err != nil {
			return ObjectInfo{}, fmt.Errorf("natsx: seal workspace object: %w", err)
		}
		staged.PlaintextBytes = size
		return ObjectInfo{Name: name, Size: size, Staged: &StagedObject{
			Name: name, Staging: staged.Staging, Digest: staged.Digest,
			Chunks: staged.Chunks, CipherBytes: staged.CipherBytes, PlaintextBytes: size,
		}}, nil
	}
	// VerifiedPut owns the whole object write: chunks with checked
	// acknowledgements, the stored-count verification, the compare-and-set
	// meta commit, and the replaced version's retirement only after the new
	// meta is committed. A failed write never published a meta, so there is
	// nothing to roll back and no tombstone to race a concurrent writer.
	info, seq, putErr := VerifiedPut(ctx, s.js, s.bucket, meta, pr)
	if putErr != nil {
		// Unblock the encryptor: the writer stopped reading, so its next
		// Write would otherwise wait forever.
		_ = pr.CloseWithError(putErr)
	}
	if err := <-encErr; err != nil {
		return ObjectInfo{}, fmt.Errorf("natsx: seal workspace object: %w", err)
	}
	if putErr != nil {
		return ObjectInfo{}, fmt.Errorf("natsx: put workspace object: %w", putErr)
	}
	if err := s.indexWorkspaceReference(ctx, name, info.NUID); err != nil {
		// The object is committed and whole; the backstop sweep reindexes
		// references on its next pass. The failure is returned for a retry
		// rather than deleting a name this write may no longer own.
		return ObjectInfo{}, fmt.Errorf("natsx: index workspace object: %w", err)
	}

	// The size is only known once the stream ended, so it is a second,
	// compare-and-set meta update chained to the committed write's sequence.
	// It is metadata, not authentication: a tampered size can only misreport
	// a download's length, never change what decrypts.
	meta.Metadata[metadataPlaintextSize] = strconv.FormatInt(size, 10)
	if _, err := verifiedUpdateMeta(ctx, s.js, s.bucket, name, info, seq); err != nil {
		return ObjectInfo{}, fmt.Errorf("natsx: record workspace object size: %w", err)
	}
	return ObjectInfo{Name: name, Size: size, ModTime: info.ModTime}, nil
}

// Delete removes the named object from the tenant's workspace. It validates
// like Put, and deleting an object that is already gone is not an error: the
// intake cleanup path deletes objects it stored, and a retry must be safe.
func (s *SealedStore) Delete(ctx context.Context, tenant tenancy.Key, thread, name string) error {
	if err := s.checkTarget(tenant, thread, name); err != nil {
		return err
	}
	info, err := s.store.GetInfo(ctx, name, jetstream.GetObjectInfoShowDeleted())
	if errors.Is(err, jetstream.ErrObjectNotFound) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("natsx: inspect workspace object for delete: %w", err)
	}
	var body *jetstream.ObjectInfo
	if info.Opts != nil && info.Opts.Link != nil && info.Opts.Link.Name != "" && info.Opts.Link.Bucket == s.bucket {
		body, err = s.store.GetInfo(ctx, info.Opts.Link.Name, jetstream.GetObjectInfoShowDeleted())
		if errors.Is(err, jetstream.ErrObjectNotFound) {
			body = nil
		} else if err != nil {
			return fmt.Errorf("natsx: inspect workspace body for delete: %w", err)
		}
	}
	// The deletes below are destructive steps whose paired quota releases —
	// the staged source's and the linked body's — must not depend on the
	// tombstones surviving a later overwrite or bucket expiry: a crash between
	// a delete and its release would leave the claim's quota leaked for good,
	// so each durable release intent is recorded first. An intent that cannot
	// be recorded — a full backlog, a transient store failure — fails the
	// whole delete before anything is destroyed, which keeps the refusal
	// transient; replays re-record idempotently, which keeps the
	// already-deleted retry path admitted even against a full backlog.
	if source := info.Metadata[metadataStagedSource]; source != "" {
		if parts := strings.Split(source, "/"); len(parts) == 3 {
			if err := prepareRetiredStagingRelease(ctx, s.js, s.stagingBucket, source, parts[2], stagingReleaseGuard{
				Bucket: s.bucket, Name: name, NUID: info.NUID,
			}); err != nil {
				return fmt.Errorf("natsx: record finalized staging release intent: %w", err)
			}
		}
	}
	if body != nil {
		if err := PrepareRetiredStagingRelease(ctx, s.js, s.bucket, body.Name, body.NUID); err != nil {
			return fmt.Errorf("natsx: record deleted body release intent: %w", err)
		}
	}
	if !info.Deleted {
		if err := s.store.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
			return fmt.Errorf("natsx: delete workspace object: %w", err)
		}
	}
	// Tombstones retain the staged source. Repeating this release after the
	// original delete is what repairs a post-delete quota failure.
	if source := info.Metadata[metadataStagedSource]; source != "" {
		parts := strings.Split(source, "/")
		if len(parts) == 3 {
			if err := ReleaseRetiredStaging(ctx, s.js, s.stagingBucket, source, parts[2]); err != nil {
				return fmt.Errorf("natsx: release finalized staging quota: %w", err)
			}
		}
	}
	if info.Opts != nil && info.Opts.Link != nil && info.Opts.Link.Name != "" && info.Opts.Link.Bucket == s.bucket {
		if err := s.store.Delete(ctx, info.Opts.Link.Name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
			return fmt.Errorf("natsx: delete workspace object body: %w", err)
		}
		if body != nil {
			if err := ReleaseRetiredStaging(ctx, s.js, s.bucket, body.Name, body.NUID); err != nil {
				return fmt.Errorf("natsx: release deleted staging: %w", err)
			}
		}
	} else if info.Deleted {
		// A non-link body may have been tombstoned before its chunks were
		// purged. Republishing the delete is idempotent and retries that purge.
		if err := s.store.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
			return fmt.Errorf("natsx: finish workspace object delete: %w", err)
		}
	}
	return nil
}

// Get returns a reader that decrypts the named object. The caller must close
// it: seal authenticates every unread frame on Close, which is what stops a
// short read from suppressing a later authentication failure.
func (s *SealedStore) Get(ctx context.Context, tenant tenancy.Key, thread, name string) (io.ReadCloser, error) {
	if err := s.checkTarget(tenant, thread, name); err != nil {
		return nil, err
	}
	meta, err := s.store.GetInfo(ctx, name)
	if err != nil {
		return nil, fmt.Errorf("natsx: get workspace object: %w", err)
	}
	var obj io.ReadCloser
	var info *jetstream.ObjectInfo
	if meta.Opts != nil && meta.Opts.Link != nil && meta.Opts.Link.Bucket != s.bucket {
		// Preserve pre-existing cross-bucket links. Runtime-written current
		// pointers are same-bucket and take the consumer-free path below.
		linked, err := s.store.Get(ctx, name)
		if err != nil {
			return nil, fmt.Errorf("natsx: get workspace link: %w", err)
		}
		obj = linked
		info, err = linked.Info()
		if err != nil {
			_ = obj.Close()
			return nil, fmt.Errorf("natsx: workspace object info: %w", err)
		}
	} else {
		info = meta
		if meta.Opts != nil && meta.Opts.Link != nil {
			info, err = s.store.GetInfo(ctx, meta.Opts.Link.Name)
			if err != nil {
				return nil, fmt.Errorf("natsx: get workspace object body: %w", err)
			}
		}
		obj, err = newDirectObjectReader(ctx, s, info)
		if err != nil {
			return nil, err
		}
	}
	wrapped, err := wrappedFromInfo(info)
	if err != nil {
		_ = obj.Close()
		return nil, err
	}
	if err := validateWrapped(tenant, thread, wrapped); err != nil {
		_ = obj.Close()
		return nil, err
	}
	dek, owns, err := s.unwrapForRead(ctx, wrapped)
	if err != nil {
		_ = obj.Close()
		return nil, err
	}
	addr, err := sealedAddress(tenant, thread, name)
	if err != nil {
		if owns {
			dek.Destroy()
		}
		_ = obj.Close()
		return nil, err
	}
	rc, err := seal.NewDecryptReader(obj, dek, addr, plaintextCeiling(info))
	if err != nil {
		if owns {
			dek.Destroy()
		}
		_ = obj.Close()
		return nil, fmt.Errorf("natsx: unseal workspace object: %w", err)
	}
	return &sealedReader{rc: rc, obj: obj, dek: dek, owns: owns}, nil
}

// Stat returns one object's information without decrypting it. Size is the
// plaintext size when the object recorded it.
func (s *SealedStore) Stat(ctx context.Context, tenant tenancy.Key, thread, name string) (ObjectInfo, error) {
	if err := s.checkTarget(tenant, thread, name); err != nil {
		return ObjectInfo{}, err
	}
	info, err := s.store.GetInfo(ctx, name)
	if err != nil {
		return ObjectInfo{}, fmt.Errorf("natsx: stat workspace object: %w", err)
	}
	info, err = s.resolveLink(ctx, info)
	if err != nil {
		return ObjectInfo{}, err
	}
	return objectInfo(info), nil
}

// List returns every object in the tenant's workspace. Object names are IDs and
// paths, never content, so a caller filters by its own prefix.
func (s *SealedStore) List(ctx context.Context, tenant tenancy.Key) ([]ObjectInfo, error) {
	if err := s.checkTenant(tenant); err != nil {
		return nil, err
	}
	infos, err := s.store.List(ctx)
	if errors.Is(err, jetstream.ErrNoObjectsFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("natsx: list workspace: %w", err)
	}
	out := make([]ObjectInfo, 0, len(infos))
	for _, info := range infos {
		if info.Metadata[metadataStaged] != "" {
			// Immutable bodies are addressed through their current links.
			continue
		}
		info, err = s.resolveLink(ctx, info)
		if err != nil {
			return nil, err
		}
		out = append(out, objectInfo(info))
	}
	return out, nil
}

func (s *SealedStore) resolveLink(ctx context.Context, info *jetstream.ObjectInfo) (*jetstream.ObjectInfo, error) {
	if info.Opts == nil || info.Opts.Link == nil || info.Opts.Link.Name == "" {
		return info, nil
	}
	linkName, modTime := info.Name, info.ModTime
	resolved, err := s.store.GetInfo(ctx, info.Opts.Link.Name)
	if err != nil {
		return nil, fmt.Errorf("natsx: stat workspace link: %w", err)
	}
	resolved.Name, resolved.ModTime = linkName, modTime
	return resolved, nil
}

// checkTenant rejects a caller addressing a workspace other than this store's.
func (s *SealedStore) checkTenant(tenant tenancy.Key) error {
	if tenant != s.tenant {
		return ErrTenantMismatch
	}
	return nil
}

// checkTarget validates every value that becomes an object key or part of the
// authenticated address.
func (s *SealedStore) checkTarget(tenant tenancy.Key, thread, name string) error {
	if err := s.checkTenant(tenant); err != nil {
		return err
	}
	if !ValidID(thread) {
		return fmt.Errorf("natsx: workspace thread: %w", ErrInvalidID)
	}
	if s.thread != "" && thread != s.thread {
		return ErrThreadMismatch
	}
	if !validObjectName(name) {
		return ErrInvalidObjectName
	}
	return nil
}

// keyFor returns the DEK a write uses: the delivered one on a node, the
// thread's current one in the core.
func (s *SealedStore) keyFor(ctx context.Context, thread string) (threadKey, error) {
	if s.thread != "" {
		if thread != s.thread {
			return threadKey{}, ErrThreadMismatch
		}
		if s.dek.IsZero() {
			return threadKey{}, ErrNoWorkspaceKey
		}
		return threadKey{dek: s.dek, wrapped: s.wrapped}, nil
	}
	return s.ensureThreadKey(ctx, thread)
}

// unwrapForRead returns the DEK for one object, and whether the caller owns it.
// The core unwraps the object's own record every time, so destroying the
// tenant's KEK takes effect on the very next read rather than when a cache
// expires.
func (s *SealedStore) unwrapForRead(ctx context.Context, wrapped keyring.WrappedDEK) (keyring.DEK, bool, error) {
	if s.thread != "" {
		return s.dek, false, nil
	}
	if s.km == nil {
		return keyring.DEK{}, false, ErrKeyManagerRequired
	}
	dek, err := s.km.UnwrapDEK(ctx, wrapped)
	if err != nil {
		return keyring.DEK{}, false, fmt.Errorf("natsx: unwrap workspace DEK: %w", err)
	}
	return dek, true, nil
}

// ensureThreadKey returns the thread's DEK, creating the per-thread marker on
// first use. A concurrent first writer is resolved by re-reading the marker
// after writing it, so both processes converge on whoever wrote last; every
// object still records its own wrapped DEK, so a lost race can never make an
// object unreadable by the core.
func (s *SealedStore) ensureThreadKey(ctx context.Context, thread string) (threadKey, error) {
	if s.km == nil {
		return threadKey{}, ErrKeyManagerRequired
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if k, ok := s.keys[thread]; ok {
		return k, nil
	}

	marker := fmt.Sprintf(workspaceKeyObject, thread)
	info, err := s.store.GetInfo(ctx, marker)
	switch {
	case err == nil:
		k, err := s.unwrapMarker(ctx, thread, info)
		if err != nil {
			return threadKey{}, err
		}
		s.keys[thread] = k
		return k, nil
	case !errors.Is(err, jetstream.ErrObjectNotFound):
		return threadKey{}, fmt.Errorf("natsx: read workspace key record: %w", err)
	}

	// First use for this thread: mint the DEK in the key manager (OpenBao
	// transit generates it server-side) and publish its wrapped form. The
	// marker write is a verified one, so a concurrent first writer that
	// commits its own marker first wins the compare-and-set; both
	// processes then converge on it by the re-read below.
	_, wrapped, err := s.km.GenerateDEK(ctx, WorkspaceKEKID(s.tenant), keyring.KeyID(thread))
	if err != nil {
		return threadKey{}, fmt.Errorf("natsx: create workspace DEK: %w", err)
	}
	encoded, err := encodeWrapped(wrapped)
	if err != nil {
		return threadKey{}, err
	}
	if _, _, err := VerifiedPut(ctx, s.js, s.bucket, jetstream.ObjectMeta{
		Name:     marker,
		Metadata: map[string]string{metadataWrappedDEK: encoded},
	}, bytes.NewReader(nil)); err != nil && !errors.Is(err, ErrPutConflict) {
		return threadKey{}, fmt.Errorf("natsx: record workspace DEK: %w", err)
	}
	info, err = s.store.GetInfo(ctx, marker)
	if err != nil {
		return threadKey{}, fmt.Errorf("natsx: read back workspace DEK: %w", err)
	}
	k, err := s.unwrapMarker(ctx, thread, info)
	if err != nil {
		return threadKey{}, err
	}
	s.keys[thread] = k
	return k, nil
}

// unwrapMarker turns a key record's metadata into the thread's DEK.
func (s *SealedStore) unwrapMarker(ctx context.Context, thread string, info *jetstream.ObjectInfo) (threadKey, error) {
	wrapped, err := wrappedFromInfo(info)
	if err != nil {
		return threadKey{}, err
	}
	if err := validateWrapped(s.tenant, thread, wrapped); err != nil {
		return threadKey{}, err
	}
	dek, err := s.km.UnwrapDEK(ctx, wrapped)
	if err != nil {
		return threadKey{}, fmt.Errorf("natsx: unwrap workspace DEK: %w", err)
	}
	return threadKey{dek: dek, wrapped: wrapped}, nil
}

func (s *SealedStore) indexWorkspaceReference(ctx context.Context, name, id string) error {
	stream, err := s.js.Stream(ctx, "OBJ_"+s.bucket)
	if err != nil {
		return err
	}
	subject := "$O." + s.bucket + ".M." + base64.URLEncoding.EncodeToString([]byte(name))
	msg, err := stream.GetLastMsgForSubject(ctx, subject)
	if err != nil {
		return err
	}
	return SetStagingReference(ctx, s.js, s.bucket, id, msg.Sequence, true)
}

// sealedReader closes the sealed stream, the object and the DEK it unwrapped.
type sealedReader struct {
	rc   io.ReadCloser
	obj  io.Closer
	dek  keyring.DEK
	owns bool
}

func (r *sealedReader) Read(p []byte) (int, error) { return r.rc.Read(p) }

func (r *sealedReader) Close() error {
	err := r.rc.Close()
	if cerr := r.obj.Close(); err == nil {
		err = cerr
	}
	if r.owns {
		r.dek.Destroy()
	}
	return err
}

// validObjectName refuses an object key that is absolute, too long, or
// contains an empty, "." or ".." segment. The same rule guards what reaches the
// object store's chunk subjects.
func validObjectName(name string) bool {
	if name == "" || len(name) > maxObjectNameBytes || strings.HasPrefix(name, "/") {
		return false
	}
	for _, part := range strings.Split(name, "/") {
		switch part {
		case "", ".", "..":
			return false
		}
	}
	for _, c := range name {
		if c < 0x20 || c == 0x7f {
			return false
		}
	}
	return true
}

// sealedAddress is what the ciphertext is bound to. seal's object address takes
// exactly two components and permits no "/" in either, while a workspace name
// is a full object key that may be long and contain slashes. The address is
// therefore the thread plus the SHA-256 of the exact object key: moving the
// object to another key, thread or tenant changes the address and the object
// stops authenticating, without weakening the binding to a truncated name.
func sealedAddress(tenant tenancy.Key, thread, name string) (seal.ObjectAddress, error) {
	sum := sha256.Sum256([]byte(name))
	object := thread + ":" + hex.EncodeToString(sum[:])
	addr, err := seal.NewObjectAddress(tenant.String(), object)
	if err != nil {
		return seal.ObjectAddress{}, fmt.Errorf("natsx: workspace address: %w", err)
	}
	return addr, nil
}

// validateWrapped binds a wrapped DEK to the tenant's KEK and the thread it
// protects. The record carries both, so a record lifted from another object or
// another tenant is refused before it reaches the key manager.
func validateWrapped(tenant tenancy.Key, thread string, wrapped keyring.WrappedDEK) error {
	if err := wrapped.Validate(); err != nil {
		return fmt.Errorf("natsx: workspace key: %w", err)
	}
	if wrapped.KEKID != WorkspaceKEKID(tenant) || wrapped.KeyID != keyring.KeyID(thread) {
		return ErrWorkspaceKeyMismatch
	}
	return nil
}

// encodeWrapped renders a wrapped DEK for object metadata.
func encodeWrapped(wrapped keyring.WrappedDEK) (string, error) {
	raw, err := wrapped.MarshalBinary()
	if err != nil {
		return "", fmt.Errorf("natsx: encode workspace key: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(raw), nil
}

// wrappedFromInfo reads and validates the wrapped DEK an object carries.
func wrappedFromInfo(info *jetstream.ObjectInfo) (keyring.WrappedDEK, error) {
	if info == nil || info.Metadata == nil {
		return keyring.WrappedDEK{}, ErrNoWorkspaceKey
	}
	encoded := info.Metadata[metadataWrappedDEK]
	if encoded == "" {
		return keyring.WrappedDEK{}, ErrNoWorkspaceKey
	}
	raw, err := base64.RawURLEncoding.DecodeString(encoded)
	if err != nil {
		return keyring.WrappedDEK{}, ErrNoWorkspaceKey
	}
	var wrapped keyring.WrappedDEK
	if err := wrapped.UnmarshalBinary(raw); err != nil {
		return keyring.WrappedDEK{}, fmt.Errorf("natsx: workspace key record: %w", err)
	}
	return wrapped, nil
}

// objectInfo maps an object store record to the store's view, preferring the
// recorded plaintext size.
func objectInfo(info *jetstream.ObjectInfo) ObjectInfo {
	size := ciphertextSize(info)
	out := ObjectInfo{Name: info.Name, Size: size, ModTime: info.ModTime}
	if raw, ok := info.Metadata[metadataPlaintextSize]; ok {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n >= 0 && n <= size {
			out.Size = n
		}
	}
	return out
}

// ciphertextSize converts the store's unsigned length, saturating rather than
// wrapping. An object larger than MaxInt64 is not a workspace object.
func ciphertextSize(info *jetstream.ObjectInfo) int64 {
	if info == nil {
		return 0
	}
	if info.Size > math.MaxInt64 {
		return math.MaxInt64
	}
	return int64(info.Size)
}

// plaintextCeiling is the decryption ceiling for one object: its recorded
// plaintext size when that is believable, otherwise the ciphertext size, which
// is always at least as large as the plaintext.
func plaintextCeiling(info *jetstream.ObjectInfo) int64 {
	if info == nil {
		return 1
	}
	size := ciphertextSize(info)
	if raw, ok := info.Metadata[metadataPlaintextSize]; ok {
		if n, err := strconv.ParseInt(raw, 10, 64); err == nil && n > 0 && n <= size {
			return n
		}
	}
	if size <= 0 {
		return 1
	}
	return size
}

// WorkspaceTTLFromEnv returns WORKSPACE_TTL as a duration, defaulting to
// DefaultWorkspaceTTL. A malformed or non-positive value is an error rather
// than a silent fallback: a shorter retention than the operator intended loses
// files, and a longer one keeps them past the design's promise.
func WorkspaceTTLFromEnv() (time.Duration, error) {
	raw := os.Getenv("WORKSPACE_TTL")
	if raw == "" {
		return DefaultWorkspaceTTL, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil {
		return 0, fmt.Errorf("natsx: WORKSPACE_TTL: %w", err)
	}
	if d <= 0 {
		return 0, errors.New("natsx: WORKSPACE_TTL must be positive")
	}
	return d, nil
}

// CheckWorkspaceTTL refuses a workspace retention shorter than the sandbox
// maximum lifetime. An archive must outlive the sandbox it came from, or a
// resumed thread starts with an empty workspace.
func CheckWorkspaceTTL(ttl, maxLifetime time.Duration) error {
	if ttl <= 0 {
		return errors.New("natsx: WORKSPACE_TTL must be positive")
	}
	if maxLifetime <= 0 {
		return errors.New("natsx: sandbox maximum lifetime must be positive")
	}
	if ttl < maxLifetime {
		return fmt.Errorf(
			"natsx: WORKSPACE_TTL %s is shorter than SANDBOX_MAX_LIFETIME %s", ttl, maxLifetime)
	}
	return nil
}

// KeyManagerFromEnv opens the key manager the core processes use to wrap and
// unwrap workspace DEKs: OpenBao transit in development and production alike.
// OPENBAO_ADDR and the selected auth method are required; a core with no key
// manager can neither read nor write the workspace, so failing at startup is
// the only answer that is not an outage later. Credentials never appear in an
// error, a log line or the returned value.
func KeyManagerFromEnv(ctx context.Context) (keyring.KeyManager, error) {
	cfg := baoauth.ConfigFromEnv()
	if cfg.Address == "" {
		return nil, errors.New("natsx: OPENBAO_ADDR and OpenBao auth are required for workspace encryption")
	}
	tokens, err := baoauth.NewTokenSource(cfg)
	if err != nil {
		return nil, fmt.Errorf("natsx: OpenBao auth: %w", err)
	}
	km, err := openbaotransit.Open(ctx, openbaotransit.Config{
		Address:     cfg.Address,
		TokenSource: tokens,
		MountPath:   os.Getenv("OPENBAO_TRANSIT_MOUNT"),
	})
	if err != nil {
		return nil, fmt.Errorf("natsx: openbao transit: %w", err)
	}
	return km, nil
}
