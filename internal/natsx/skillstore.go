package natsx

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"strconv"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// The shared skill store holds a tenant's verified skill bundles, keyed by
// bundle hash, so a run's skills reload on any node: a replay on another node,
// or after the node's local cache evicted the bundle, reads the store instead
// of a signed URL that may have expired or a source that may have changed.
//
// Every object is sealed under the tenant's KEK (WorkspaceKEKID), the same
// envelope as the workspace: a DEK wraps under the KEK, seal encrypts under an
// address bound to tenant/scope/name, and NATS never holds a plaintext bundle.
//
// Unlike the workspace there is no shared per-scope DEK marker. Each Put mints
// its own DEK and records its wrapped form in the object's own metadata, in the
// same single Put as the data. So two nodes writing one hash at once each
// leave a self-consistent object (whichever Put lands last is the object), and
// no marker can expire under the bucket's TTL and split nodes across DEKs. The
// cost is one key-service call per write, and writes are rare: once per
// tenant and hash per refresh period.
//
// R5's tenant shred must purge skills-<tenant key> alongside ws-<tenant key>.

const skillBucketPrefix = "skills-"

// SkillStoreScope is the DEK scope of the skill store: the key id of its
// wrapped DEKs and the scope component of its sealed address. It contains a
// '.', which ValidID refuses, so it can never equal a workspace thread id.
const SkillStoreScope = "skill.bundles"

// The retention arithmetic. A load that finds its tenant's stored copy older
// than SkillStoreRefreshAge (judged with SkillStoreClockSkew of allowance, see
// SkillStoreStale) writes it again, so at every load the object is at most
// 12 h old by the server's clock. It then has to outlive the longest run (7 d,
// max_run_seconds) and the longest approval hold (7 d), 14 d in all. The TTL is
// therefore 16 d: 14 d + 12 h refresh age + 1 h skew + 35 h of margin. The TTL
// is the bucket's (JetStream applies it as the object stream's MaxAge) and is
// measured from the object's last write on the server.
const (
	// SkillStoreRetention is the skill bucket's TTL.
	SkillStoreRetention = 16 * 24 * time.Hour
	// SkillStoreRefreshAge is how old a stored copy may be, by the server's
	// clock, before a load writes it again.
	SkillStoreRefreshAge = 12 * time.Hour
	// SkillStoreClockSkew is the allowance for this node's clock against
	// the server's: an object's ModTime is the server's timestamp, and
	// SkillStoreStale compares it with the local clock.
	SkillStoreClockSkew = time.Hour
)

// SkillStoreStale reports whether a stored copy last written at modTime (the
// server's timestamp) should be written again, judged by the local clock now.
// The skew allowance makes a node whose clock runs behind the server's still
// refresh before the server-side age passes SkillStoreRefreshAge.
func SkillStoreStale(modTime, now time.Time) bool {
	return now.Sub(modTime)+SkillStoreClockSkew > SkillStoreRefreshAge
}

// The skill store's metadata keys besides the wrapped DEK (metadataWrappedDEK,
// which names the tenant's KEK and the scope): the sealed plaintext's size,
// which bounds decryption, and the bundle's uncompressed size, which a loader
// weighs its memory reservation by before it reads anything. None carries a
// skill name or hash; the object name is the hash, which the design needs as
// the key.
const (
	skillPlaintextSize = "ar-plaintext-bytes"
	skillBundleSize    = "ar-bundle-bytes"
)

// ErrSkillChunksMissing is returned for a stored object whose metadata names a
// version whose chunks are gone (purged by an eviction whose metadata delete
// did not happen). It is a content failure, found without waiting on chunks
// that will never arrive.
var ErrSkillChunksMissing = errors.New("natsx: skill object chunks are missing")

// ErrInvalidSkillHash is returned for a hash that is not
// "sha256:<64 lowercase hex>".
var ErrInvalidSkillHash = errors.New("natsx: invalid skill hash")

// SkillObjectInfo describes one stored bundle. NUID changes with every write,
// so a reader can tell whether the object it read is still the stored one.
type SkillObjectInfo struct {
	NUID    string
	ModTime time.Time
	// PlaintextBytes is the sealed plaintext's size (the compressed
	// bundle), BundleBytes the bundle's uncompressed size; 0 when the
	// object does not record it.
	PlaintextBytes int64
	BundleBytes    int64
	// CipherBytes is the stored (sealed) object's size.
	CipherBytes int64
}

// SkillStore is one tenant's shared skill store.
//
// It is safe for concurrent use.
type SkillStore struct {
	js     jetstream.JetStream
	stream jetstream.Stream
	store  jetstream.ObjectStore
	tenant tenancy.Key
	km     keyring.KeyManager
}

// SkillBucketName returns the tenant's skill bucket name, "skills-<tenant
// key>", or "" for a zero key, which no tenant owns.
func SkillBucketName(k tenancy.Key) string {
	if k.IsZero() {
		return ""
	}
	return skillBucketPrefix + k.String()
}

// SkillBucket returns the tenant's shared skill store, creating it on first
// use with SkillStoreRetention as its TTL. The tenant key must come from the
// verified run, never from a request value: it is the only thing that selects
// the bucket and the KEK.
//
// km is required. A store that could not seal its objects would hold plaintext
// bundles in NATS, so without a key manager the caller has no store at all.
func SkillBucket(ctx context.Context, js jetstream.JetStream, k tenancy.Key, km keyring.KeyManager) (*SkillStore, error) {
	if k.IsZero() || !ValidID(k.String()) {
		return nil, fmt.Errorf("natsx: skill bucket: tenant key: %w", ErrInvalidID)
	}
	if km == nil {
		return nil, ErrKeyManagerRequired
	}
	store, err := js.CreateOrUpdateObjectStore(ctx, jetstream.ObjectStoreConfig{
		Bucket:  SkillBucketName(k),
		TTL:     SkillStoreRetention,
		Storage: jetstream.FileStorage,
	})
	if err != nil {
		return nil, fmt.Errorf("natsx: open skill bucket: %w", err)
	}
	stream, err := js.Stream(ctx, "OBJ_"+SkillBucketName(k))
	if err != nil {
		return nil, fmt.Errorf("natsx: open skill bucket stream: %w", err)
	}
	return &SkillStore{js: js, stream: stream, store: store, tenant: k, km: km}, nil
}

// SkillObjectName is a bundle's key in the skill bucket: "sha256/<hex>".
func SkillObjectName(hash string) (string, error) {
	hexPart, ok := strings.CutPrefix(hash, "sha256:")
	if !ok || len(hexPart) != 64 {
		return "", ErrInvalidSkillHash
	}
	for _, r := range hexPart {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') {
			return "", ErrInvalidSkillHash
		}
	}
	return "sha256/" + hexPart, nil
}

// Stat returns the stored object's information. A missing object is an error
// wrapping jetstream.ErrObjectNotFound.
func (s *SkillStore) Stat(ctx context.Context, tenant tenancy.Key, hash string) (SkillObjectInfo, error) {
	name, err := s.target(tenant, hash)
	if err != nil {
		return SkillObjectInfo{}, err
	}
	info, err := s.store.GetInfo(ctx, name)
	if err != nil {
		return SkillObjectInfo{}, fmt.Errorf("natsx: stat skill object: %w", err)
	}
	return skillInfo(info), nil
}

// skillInfo maps an object store record to the store's view.
func skillInfo(info *jetstream.ObjectInfo) SkillObjectInfo {
	out := SkillObjectInfo{NUID: info.NUID, ModTime: info.ModTime, CipherBytes: ciphertextSize(info)}
	if n, err := strconv.ParseInt(info.Metadata[skillPlaintextSize], 10, 64); err == nil && n > 0 {
		out.PlaintextBytes = n
	}
	if n, err := strconv.ParseInt(info.Metadata[skillBundleSize], 10, 64); err == nil && n > 0 {
		out.BundleBytes = n
	}
	return out
}

// Put seals data under a freshly minted DEK and writes it in one Put, its
// wrapped DEK, plaintext size and the bundle's uncompressed size (bundleBytes)
// in the same object metadata. There is no second write that a reader or a
// concurrent writer could observe half done.
func (s *SkillStore) Put(ctx context.Context, tenant tenancy.Key, hash string, data []byte, bundleBytes int64) error {
	name, err := s.target(tenant, hash)
	if err != nil {
		return err
	}
	addr, err := sealedAddress(tenant, SkillStoreScope, name)
	if err != nil {
		return err
	}
	dek, wrapped, err := s.km.GenerateDEK(ctx, WorkspaceKEKID(tenant), keyring.KeyID(SkillStoreScope))
	if err != nil {
		return fmt.Errorf("natsx: create skill DEK: %w", err)
	}
	defer dek.Destroy()
	encoded, err := encodeWrapped(wrapped)
	if err != nil {
		return err
	}
	var sealed bytes.Buffer
	w, err := seal.NewEncryptWriter(&sealed, dek, addr)
	if err != nil {
		return fmt.Errorf("natsx: seal skill object: %w", err)
	}
	if _, err := w.Write(data); err != nil {
		return fmt.Errorf("natsx: seal skill object: %w", err)
	}
	if err := w.Close(); err != nil {
		return fmt.Errorf("natsx: seal skill object: %w", err)
	}
	meta := jetstream.ObjectMeta{
		Name: name,
		Metadata: map[string]string{
			metadataWrappedDEK: encoded,
			skillPlaintextSize: strconv.Itoa(len(data)),
			skillBundleSize:    strconv.FormatInt(bundleBytes, 10),
		},
	}
	info, err := s.store.Put(ctx, meta, &sealed)
	if err != nil {
		return fmt.Errorf("natsx: put skill object: %w", err)
	}
	// A bundle whose chunks the stream does not hold must not become the
	// stored object a node's next skill load reads; the refusal is transient
	// and the loader falls back to the source and writes it back.
	if err := verifyStoredPut(ctx, s.js, s.store, SkillBucketName(s.tenant), name, info); err != nil {
		return fmt.Errorf("natsx: put skill object: %w", err)
	}
	return nil
}

// Get reads and decrypts the stored object, returning at most limit bytes of
// plaintext and the information of the version it read. A key-service error
// is returned wrapped as the key manager reported it; a content failure (a
// record or ciphertext that does not authenticate, a corrupt object) wraps its
// sentinel.
func (s *SkillStore) Get(ctx context.Context, tenant tenancy.Key, hash string, limit int64) ([]byte, SkillObjectInfo, error) {
	name, err := s.target(tenant, hash)
	if err != nil {
		return nil, SkillObjectInfo{}, err
	}
	obj, err := s.store.Get(ctx, name)
	if err != nil {
		return nil, SkillObjectInfo{}, fmt.Errorf("natsx: get skill object: %w", err)
	}
	defer func() { _ = obj.Close() }()
	info, err := obj.Info()
	if err != nil {
		return nil, SkillObjectInfo{}, fmt.Errorf("natsx: skill object info: %w", err)
	}
	read := skillInfo(info)
	if info.Size > 0 {
		// The object store's reader waits for chunks until its deadline; a
		// version whose chunks were purged is found here instead.
		if _, err := s.stream.GetLastMsgForSubject(ctx, s.chunkSubject(info.NUID)); err != nil {
			if errors.Is(err, jetstream.ErrMsgNotFound) {
				return nil, read, ErrSkillChunksMissing
			}
			return nil, read, fmt.Errorf("natsx: skill object chunks: %w", err)
		}
	}
	wrapped, err := wrappedFromInfo(info)
	if err != nil {
		return nil, read, err
	}
	if err := validateWrapped(tenant, SkillStoreScope, wrapped); err != nil {
		return nil, read, err
	}
	addr, err := sealedAddress(tenant, SkillStoreScope, name)
	if err != nil {
		return nil, read, err
	}
	dek, err := s.km.UnwrapDEK(ctx, wrapped)
	if err != nil {
		return nil, read, fmt.Errorf("natsx: unwrap skill DEK: %w", err)
	}
	defer dek.Destroy()
	ceiling := min(ciphertextSize(info), limit)
	if ceiling <= 0 {
		ceiling = 1
	}
	rc, err := seal.NewDecryptReader(obj, dek, addr, ceiling)
	if err != nil {
		return nil, read, fmt.Errorf("natsx: unseal skill object: %w", err)
	}
	data, rerr := io.ReadAll(rc)
	cerr := rc.Close()
	if rerr != nil {
		return nil, read, fmt.Errorf("natsx: read skill object: %w", rerr)
	}
	if cerr != nil {
		return nil, read, fmt.Errorf("natsx: read skill object: %w", cerr)
	}
	return data, read, nil
}

// Delete removes the stored object. A missing object is not an error.
func (s *SkillStore) Delete(ctx context.Context, tenant tenancy.Key, hash string) error {
	name, err := s.target(tenant, hash)
	if err != nil {
		return err
	}
	if err := s.store.Delete(ctx, name); err != nil && !errors.Is(err, jetstream.ErrObjectNotFound) {
		return fmt.Errorf("natsx: delete skill object: %w", err)
	}
	return nil
}

// PurgeVersion removes the chunks of one version of the stored object, the
// version whose NUID a reader saw fail. A newer version written meanwhile has
// another NUID, so its chunks are never touched. The object's metadata is
// left in place: if it still names the purged version, reads of it fail as a
// content failure until the next write replaces it (a load that falls back to
// the source writes it back) or the TTL expires it.
func (s *SkillStore) PurgeVersion(ctx context.Context, tenant tenancy.Key, hash, nuid string) error {
	if _, err := s.target(tenant, hash); err != nil {
		return err
	}
	if !validNUID(nuid) {
		return fmt.Errorf("natsx: skill object version: %w", ErrInvalidID)
	}
	if err := s.stream.Purge(ctx, jetstream.WithPurgeSubject(s.chunkSubject(nuid))); err != nil {
		return fmt.Errorf("natsx: purge skill object version: %w", err)
	}
	return nil
}

// chunkSubject is the subject one version's chunks are stored under.
func (s *SkillStore) chunkSubject(nuid string) string {
	return "$O." + SkillBucketName(s.tenant) + ".C." + nuid
}

// validNUID admits a NUID as one subject token: alphanumerics only.
func validNUID(nuid string) bool {
	if nuid == "" || len(nuid) > 64 {
		return false
	}
	for _, r := range nuid {
		if (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
			return false
		}
	}
	return true
}

// target refuses a caller addressing another tenant's store and maps the hash
// to the object name.
func (s *SkillStore) target(tenant tenancy.Key, hash string) (string, error) {
	if tenant != s.tenant {
		return "", ErrTenantMismatch
	}
	return SkillObjectName(hash)
}
