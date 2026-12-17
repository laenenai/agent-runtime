// Package cmdjournal keeps the runtime's journal of applied App-signed commands.
//
// The journal is the runtime's default implementation of the `restore`
// capability (design §12.9): after a backup restore, the runtime replays the
// applied commands before the restorable stores serve anything. It holds only
// the signed command envelopes the App already sent — controls, approvals,
// settings documents and connection descriptors — never message content or
// person names. Every entry is sealed under a per-tenant journal DEK wrapped by
// the tenant key's KEK; an envelope that names a person is sealed under a
// per-person sub-key keyed by (tenant key, person), so erase_subject can erase
// one person's entries without touching another's.
//
// Storage is a NATS KV bucket kept outside the restorable stores, and entries
// expire after 31 days. No error or log line from this package contains an
// envelope, a person id or key material.
package cmdjournal

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/seal"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

const (
	// Bucket is the NATS KV bucket that holds the command journal.
	Bucket = "cmdjournal"
	// DefaultRetention is how long journal entries are kept: the 30-day backup
	// retention plus one day of margin (design §12.9).
	DefaultRetention = 31 * 24 * time.Hour
	// maxEnvelopeBytes is the contract's bound on one command item (8 KiB).
	maxEnvelopeBytes = 8192
	// storedVersion is the version of the stored entry format.
	storedVersion = 1
	// journalKeyID is the key id bound into every journal DEK.
	journalKeyID = keyring.KeyID("cmdjournal")
)

// journalKEKID derives the keyring KEK id for one tenant's journal from the
// tenant key. It is separate from natsx.WorkspaceKEKID (the workspace KEK)
// and from the per-person sub-keys, which are addressed by (tenant, person).
func journalKEKID(k tenancy.Key) keyring.KEKID {
	return keyring.KEKID("agent-runtime-journal-t-" + k.String())
}

// The signed object types the journal may hold. Everything else, including a
// message token or a job document, is refused: the journal holds applied
// commands only.
var commandTyps = map[string]struct{}{
	"app-thread-settings+jwt": {},
	"app-approval+jwt":        {},
	"app-control+jwt":         {},
	"app-connection+jwt":      {},
	"app-connect-confirm+jwt": {},
	"app-connect+jwt":         {},
}

// Errors returned for refused inputs. They never carry the input's value.
var (
	// ErrInvalidTenant is returned for an empty or malformed tenant key.
	ErrInvalidTenant = errors.New("cmdjournal: invalid tenant key")
	// ErrInvalidEnvelope is returned for a value that is not a signed command
	// envelope.
	ErrInvalidEnvelope = errors.New("cmdjournal: not a signed command envelope")
	// ErrInvalidPerson is returned for an empty or malformed person id.
	ErrInvalidPerson = errors.New("cmdjournal: invalid person id")
	// errKeyMissing is returned internally when an entry's DEK record is gone.
	errKeyMissing = errors.New("cmdjournal: journal key is missing")
)

// personIDRE is the contract's bound on an opaque person id (README §10).
var personIDRE = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)

// Config configures a Journal.
type Config struct {
	// Now returns the current time; nil means time.Now.
	Now func() time.Time
	// Retention is how long entries are kept; zero means DefaultRetention. It
	// must not be negative.
	Retention time.Duration
}

// Entry is one journaled signed command envelope.
type Entry struct {
	Envelope string
	At       time.Time
}

// storedEntry is the value kept in the KV bucket for one entry. Sealed holds a
// compact seal record; the envelope's plaintext and its person never appear.
type storedEntry struct {
	Version int       `json:"v"`
	At      time.Time `json:"at"`
	Sealed  []byte    `json:"sealed"`
}

// Journal stores applied signed command envelopes sealed per tenant.
type Journal struct {
	kv        jetstream.KeyValue
	km        keyring.KeyManager
	now       func() time.Time
	retention time.Duration
}

// Open opens the command journal in its own NATS KV bucket. The bucket is
// created on first use with DefaultRetention (or cfg.Retention), history 1, and
// file storage, so the entries live outside the restorable stores.
func Open(ctx context.Context, js jetstream.JetStream, km keyring.KeyManager, cfg Config) (*Journal, error) {
	if js == nil {
		return nil, errors.New("cmdjournal: jetstream is required")
	}
	if km == nil {
		return nil, errors.New("cmdjournal: key manager is required")
	}
	if !natsx.ValidID(Bucket) {
		return nil, fmt.Errorf("cmdjournal: bucket name: %w", natsx.ErrInvalidID)
	}
	retention := cfg.Retention
	if retention == 0 {
		retention = DefaultRetention
	}
	if retention < 0 {
		return nil, errors.New("cmdjournal: retention must be positive")
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   Bucket,
		TTL:      retention,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("cmdjournal: open bucket: %w", err)
	}
	now := cfg.Now
	if now == nil {
		now = time.Now
	}
	return &Journal{kv: kv, km: km, now: now, retention: retention}, nil
}

// validateTenant refuses a zero or malformed tenant key before it becomes part
// of a key.
func validateTenant(k tenancy.Key) error {
	if k.IsZero() || !natsx.ValidID(k.String()) {
		return ErrInvalidTenant
	}
	return nil
}

// validatePerson refuses an empty or malformed opaque person id.
func validatePerson(person string) error {
	if !personIDRE.MatchString(person) {
		return ErrInvalidPerson
	}
	return nil
}

// validateEnvelope refuses anything that is not a compact JWS carrying one of
// the signed command types the journal may hold. It checks shape and typ only;
// the signature itself was checked by the caller before the command was applied.
func validateEnvelope(raw string) error {
	if raw == "" || len(raw) > maxEnvelopeBytes {
		return ErrInvalidEnvelope
	}
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return ErrInvalidEnvelope
	}
	headerRaw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ErrInvalidEnvelope
	}
	if _, err := base64.RawURLEncoding.DecodeString(parts[1]); err != nil {
		return ErrInvalidEnvelope
	}
	if _, err := base64.RawURLEncoding.DecodeString(parts[2]); err != nil {
		return ErrInvalidEnvelope
	}
	var header struct {
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		return ErrInvalidEnvelope
	}
	if _, ok := commandTyps[header.Typ]; !ok {
		return ErrInvalidEnvelope
	}
	return nil
}

// personHashOf derives the non-reversible address segment for a person id.
func personHashOf(person string) string {
	sum := sha256.Sum256([]byte(person))
	return hex.EncodeToString(sum[:])
}

// tenantPrefix is the key prefix shared by every record of one tenant.
func tenantPrefix(k tenancy.Key) string { return "t." + k.String() + "." }

// tenantDEKKey names the record that holds the tenant's wrapped journal DEK.
func tenantDEKKey(k tenancy.Key) string { return tenantPrefix(k) + "dek" }

// tenantEntryKey names one tenant-scoped entry.
func tenantEntryKey(k tenancy.Key, id string) string { return tenantPrefix(k) + "e." + id }

// personPrefix is the key prefix shared by one person's sub-key and entries.
func personPrefix(k tenancy.Key, hash string) string {
	return tenantPrefix(k) + "p." + hash + "."
}

// personKEKID derives the keyring KEK id for a person's sub-key from the
// tenant key and the person hash, so the raw person id never reaches the key
// manager. It is separate from journalKEKID, the tenant journal's own key.
func personKEKID(k tenancy.Key, hash string) keyring.KEKID {
	return keyring.KEKID("agent-runtime-journal-p-" + k.String() + "-" + hash)
}

// personDEKKey names the record that holds a person's wrapped journal DEK.
func personDEKKey(k tenancy.Key, hash string) string {
	return personPrefix(k, hash) + "dek"
}

// personEntryKey names one per-person entry.
func personEntryKey(k tenancy.Key, hash, id string) string {
	return personPrefix(k, hash) + "e." + id
}

// isEntryKey reports whether key names an entry rather than a DEK record.
func isEntryKey(key string, k tenancy.Key) bool {
	rest := strings.TrimPrefix(key, tenantPrefix(k))
	if rest == key {
		return false
	}
	if strings.HasPrefix(rest, "e.") {
		return true
	}
	if strings.HasPrefix(rest, "p.") {
		parts := strings.Split(strings.TrimPrefix(rest, "p."), ".")
		return len(parts) == 3 && parts[1] == "e"
	}
	return false
}

// personHashFromKey returns the person hash encoded in key, or empty for a
// tenant-scoped record.
func personHashFromKey(key string, k tenancy.Key) string {
	rest := strings.TrimPrefix(key, tenantPrefix(k))
	if rest == key || !strings.HasPrefix(rest, "p.") {
		return ""
	}
	tail := strings.TrimPrefix(rest, "p.")
	if i := strings.Index(tail, "."); i > 0 {
		return tail[:i]
	}
	return ""
}

// keyGone reports whether a KV error means the key has no live value.
func keyGone(err error) bool {
	return errors.Is(err, jetstream.ErrKeyNotFound) || errors.Is(err, jetstream.ErrKeyDeleted)
}

// encodeWrapped renders a wrapped DEK for a KV value.
func encodeWrapped(w keyring.WrappedDEK) ([]byte, error) {
	raw, err := w.MarshalBinary()
	if err != nil {
		return nil, fmt.Errorf("cmdjournal: encode wrapped key: %w", err)
	}
	return raw, nil
}

// decodeWrapped reads a wrapped DEK from a KV value.
func decodeWrapped(raw []byte) (keyring.WrappedDEK, error) {
	var w keyring.WrappedDEK
	if err := w.UnmarshalBinary(raw); err != nil {
		return keyring.WrappedDEK{}, fmt.Errorf("cmdjournal: decode wrapped key: %w", err)
	}
	return w, nil
}

// newEntryID builds a fixed-width, time-ordered unique key segment for one entry.
func newEntryID(at time.Time) (string, error) {
	var random [16]byte
	if _, err := rand.Read(random[:]); err != nil {
		return "", fmt.Errorf("cmdjournal: entry id: %w", err)
	}
	return fmt.Sprintf("%020d_%s", at.UnixNano(), hex.EncodeToString(random[:])), nil
}

// tenantDEK returns the tenant's journal DEK, minting it under journalKEKID(k)
// on first use and recording its wrapped form at tenantDEKKey. A concurrent
// first writer is resolved by Create, so every process converges on one DEK.
func (j *Journal) tenantDEK(ctx context.Context, k tenancy.Key) (keyring.DEK, error) {
	key := tenantDEKKey(k)
	kekID := journalKEKID(k)
	entry, err := j.kv.Get(ctx, key)
	if err == nil {
		wrapped, err := decodeWrapped(entry.Value())
		if err != nil {
			return keyring.DEK{}, err
		}
		if wrapped.KEKID != kekID || wrapped.KeyID != journalKeyID {
			return keyring.DEK{}, errors.New("cmdjournal: tenant journal key does not match its tenant")
		}
		dek, err := j.km.UnwrapDEK(ctx, wrapped)
		if err != nil {
			return keyring.DEK{}, fmt.Errorf("cmdjournal: unwrap tenant journal key: %w", err)
		}
		return dek, nil
	}
	if !keyGone(err) {
		return keyring.DEK{}, fmt.Errorf("cmdjournal: read tenant journal key: %w", err)
	}

	dek, wrapped, err := j.km.GenerateDEK(ctx, kekID, journalKeyID)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("cmdjournal: create tenant journal key: %w", err)
	}
	raw, err := encodeWrapped(wrapped)
	if err != nil {
		dek.Destroy()
		return keyring.DEK{}, err
	}
	if _, err := j.kv.Create(ctx, key, raw); err != nil {
		dek.Destroy()
		if errors.Is(err, jetstream.ErrKeyExists) {
			return j.tenantDEK(ctx, k)
		}
		return keyring.DEK{}, fmt.Errorf("cmdjournal: record tenant journal key: %w", err)
	}
	return dek, nil
}

// personDEK returns the person's journal DEK, minting it under the per-person
// sub-key (tenant key, person) on first use and recording its wrapped form at
// personDEKKey. ErasePerson destroys the sub-key's KEK, which crypto-erases
// every DEK wrapped under it.
func (j *Journal) personDEK(ctx context.Context, k tenancy.Key, hash string) (keyring.DEK, error) {
	key := personDEKKey(k, hash)
	kekID := personKEKID(k, hash)
	entry, err := j.kv.Get(ctx, key)
	if err == nil {
		wrapped, err := decodeWrapped(entry.Value())
		if err != nil {
			return keyring.DEK{}, err
		}
		if wrapped.KEKID != kekID || wrapped.KeyID != journalKeyID {
			return keyring.DEK{}, errors.New("cmdjournal: person journal key does not match its person")
		}
		dek, err := j.km.UnwrapDEK(ctx, wrapped)
		if err != nil {
			return keyring.DEK{}, fmt.Errorf("cmdjournal: unwrap person journal key: %w", err)
		}
		return dek, nil
	}
	if !keyGone(err) {
		return keyring.DEK{}, fmt.Errorf("cmdjournal: read person journal key: %w", err)
	}

	dek, wrapped, err := j.km.GenerateDEK(ctx, kekID, journalKeyID)
	if err != nil {
		return keyring.DEK{}, fmt.Errorf("cmdjournal: create person journal key: %w", err)
	}
	raw, err := encodeWrapped(wrapped)
	if err != nil {
		dek.Destroy()
		return keyring.DEK{}, err
	}
	if _, err := j.kv.Create(ctx, key, raw); err != nil {
		dek.Destroy()
		if errors.Is(err, jetstream.ErrKeyExists) {
			return j.personDEK(ctx, k, hash)
		}
		return keyring.DEK{}, fmt.Errorf("cmdjournal: record person journal key: %w", err)
	}
	return dek, nil
}

// dekFor returns the DEK an entry is sealed under: the tenant's journal DEK
// when hash is empty, or the person's sub-key when it names a person.
func (j *Journal) dekFor(ctx context.Context, k tenancy.Key, hash string) (keyring.DEK, error) {
	if hash == "" {
		return j.tenantDEK(ctx, k)
	}
	return j.personDEK(ctx, k, hash)
}

// Append seals one applied signed command envelope and writes it to the
// tenant's journal. A non-empty person names a per-person command, sealed under
// that person's sub-key. The envelope is stored exactly as given, after the
// caller has verified and applied it.
func (j *Journal) Append(ctx context.Context, tenant tenancy.Key, envelope, person string) error {
	if err := validateTenant(tenant); err != nil {
		return err
	}
	if err := validateEnvelope(envelope); err != nil {
		return err
	}
	hash := ""
	if person != "" {
		if err := validatePerson(person); err != nil {
			return err
		}
		hash = personHashOf(person)
	}
	if err := j.pruneTenant(ctx, tenant); err != nil {
		return err
	}

	dek, err := j.dekFor(ctx, tenant, hash)
	if err != nil {
		return err
	}
	defer dek.Destroy()

	at := j.now().UTC()
	id, err := newEntryID(at)
	if err != nil {
		return err
	}
	key := tenantEntryKey(tenant, id)
	if hash != "" {
		key = personEntryKey(tenant, hash, id)
	}
	addr, err := seal.NewRecordAddress(tenant.String(), key)
	if err != nil {
		return fmt.Errorf("cmdjournal: entry address: %w", err)
	}
	sealed, err := seal.EncryptRecord(dek, addr, []byte(envelope), seal.Limits{})
	if err != nil {
		return fmt.Errorf("cmdjournal: seal envelope: %w", err)
	}
	data, err := json.Marshal(storedEntry{Version: storedVersion, At: at, Sealed: sealed})
	if err != nil {
		return fmt.Errorf("cmdjournal: encode entry: %w", err)
	}
	if _, err := j.kv.Create(ctx, key, data); err != nil {
		return fmt.Errorf("cmdjournal: write entry: %w", err)
	}
	return nil
}

// tenantKeys lists every KV key under the tenant's prefix.
func (j *Journal) tenantKeys(ctx context.Context, k tenancy.Key) ([]string, error) {
	keys, err := j.kv.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cmdjournal: list keys: %w", err)
	}
	prefix := tenantPrefix(k)
	out := make([]string, 0, len(keys))
	for _, key := range keys {
		if strings.HasPrefix(key, prefix) {
			out = append(out, key)
		}
	}
	return out, nil
}

// purgeKey removes key and its revision history from the bucket. A key that is
// already gone is not an error.
func (j *Journal) purgeKey(ctx context.Context, key string) error {
	if err := j.kv.Purge(ctx, key); err != nil && !keyGone(err) {
		return fmt.Errorf("cmdjournal: purge key: %w", err)
	}
	return nil
}

// pruneTenant deletes the tenant's entries older than the retention period. A
// malformed or unreadable entry is left for Replay to report rather than
// silently dropped here.
func (j *Journal) pruneTenant(ctx context.Context, k tenancy.Key) error {
	keys, err := j.tenantKeys(ctx, k)
	if err != nil {
		return err
	}
	now := j.now().UTC()
	for _, key := range keys {
		if !isEntryKey(key, k) {
			continue
		}
		raw, err := j.kv.Get(ctx, key)
		if keyGone(err) {
			continue
		}
		if err != nil {
			return fmt.Errorf("cmdjournal: read entry for retention: %w", err)
		}
		var se storedEntry
		if err := json.Unmarshal(raw.Value(), &se); err != nil {
			return fmt.Errorf("cmdjournal: decode entry for retention: %w", err)
		}
		if !se.At.IsZero() && now.Sub(se.At) > j.retention {
			if err := j.purgeKey(ctx, key); err != nil {
				return err
			}
		}
	}
	return nil
}

// Replay returns the tenant's readable entries at or after since, oldest first.
// It is what the restore sweep calls before the restorable stores serve
// anything: entries whose key was destroyed or removed are skipped (their
// ciphertext is crypto-erased and carries no command), while a corrupted entry
// or unreadable key that is not an erasure fails closed.
func (j *Journal) Replay(ctx context.Context, tenant tenancy.Key, since time.Time) ([]Entry, error) {
	if err := validateTenant(tenant); err != nil {
		return nil, err
	}
	if err := j.pruneTenant(ctx, tenant); err != nil {
		return nil, err
	}
	keys, err := j.tenantKeys(ctx, tenant)
	if err != nil {
		return nil, err
	}
	now := j.now().UTC()

	type collected struct {
		key   string
		entry Entry
	}
	list := make([]collected, 0, len(keys))
	for _, key := range keys {
		if !isEntryKey(key, tenant) {
			continue
		}
		raw, err := j.kv.Get(ctx, key)
		if keyGone(err) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("cmdjournal: read entry: %w", err)
		}
		var se storedEntry
		if err := json.Unmarshal(raw.Value(), &se); err != nil {
			return nil, fmt.Errorf("cmdjournal: decode entry: %w", err)
		}
		if se.Version != storedVersion {
			return nil, errors.New("cmdjournal: unknown entry version")
		}
		if !se.At.IsZero() && now.Sub(se.At) > j.retention {
			if err := j.purgeKey(ctx, key); err != nil {
				return nil, err
			}
			continue
		}
		if se.At.Before(since) {
			continue
		}
		dek, err := j.dekFor(ctx, tenant, personHashFromKey(key, tenant))
		if err != nil {
			if errors.Is(err, errKeyMissing) ||
				errors.Is(err, keyring.ErrKEKDestroyed) ||
				errors.Is(err, keyring.ErrKEKNotFound) {
				continue
			}
			return nil, fmt.Errorf("cmdjournal: open entry key: %w", err)
		}
		addr, err := seal.NewRecordAddress(tenant.String(), key)
		if err != nil {
			dek.Destroy()
			return nil, fmt.Errorf("cmdjournal: entry address: %w", err)
		}
		plain, err := seal.DecryptRecord(dek, addr, se.Sealed, seal.Limits{})
		dek.Destroy()
		if err != nil {
			return nil, fmt.Errorf("cmdjournal: unseal entry: %w", err)
		}
		list = append(list, collected{
			key:   key,
			entry: Entry{Envelope: string(plain), At: se.At},
		})
	}
	sort.Slice(list, func(i, j int) bool {
		if !list[i].entry.At.Equal(list[j].entry.At) {
			return list[i].entry.At.Before(list[j].entry.At)
		}
		return list[i].key < list[j].key
	})
	out := make([]Entry, len(list))
	for i := range list {
		out[i] = list[i].entry
	}
	return out, nil
}

// EraseTenant erases one tenant's journal: it destroys the tenant's journal key
// and every per-person sub-key the tenant's entries use, then removes every
// record under the tenant's prefix. It converges when retried.
func (j *Journal) EraseTenant(ctx context.Context, tenant tenancy.Key) error {
	if err := validateTenant(tenant); err != nil {
		return err
	}
	keys, err := j.tenantKeys(ctx, tenant)
	if err != nil {
		return err
	}
	hashes := make(map[string]struct{})
	for _, key := range keys {
		if hash := personHashFromKey(key, tenant); hash != "" {
			hashes[hash] = struct{}{}
		}
	}
	for hash := range hashes {
		if err := j.km.DestroyKEK(ctx, personKEKID(tenant, hash)); err != nil && !errors.Is(err, keyring.ErrKEKNotFound) {
			return fmt.Errorf("cmdjournal: destroy person key: %w", err)
		}
	}
	if err := j.km.DestroyKEK(ctx, journalKEKID(tenant)); err != nil && !errors.Is(err, keyring.ErrKEKNotFound) {
		return fmt.Errorf("cmdjournal: destroy tenant journal key: %w", err)
	}
	for _, key := range keys {
		if err := j.purgeKey(ctx, key); err != nil {
			return err
		}
	}
	return nil
}

// ErasePerson erases one person's per-person sub-key and every entry sealed
// under it within a tenant. Other persons' and the tenant's entries stay
// readable. It converges when retried.
func (j *Journal) ErasePerson(ctx context.Context, tenant tenancy.Key, person string) error {
	if err := validateTenant(tenant); err != nil {
		return err
	}
	if err := validatePerson(person); err != nil {
		return err
	}
	hash := personHashOf(person)
	keys, err := j.tenantKeys(ctx, tenant)
	if err != nil {
		return err
	}
	prefix := personPrefix(tenant, hash)
	var doomed []string
	for _, key := range keys {
		if strings.HasPrefix(key, prefix) {
			doomed = append(doomed, key)
		}
	}
	if err := j.km.DestroyKEK(ctx, personKEKID(tenant, hash)); err != nil && !errors.Is(err, keyring.ErrKEKNotFound) {
		return fmt.Errorf("cmdjournal: destroy person key: %w", err)
	}
	for _, key := range doomed {
		if err := j.purgeKey(ctx, key); err != nil {
			return err
		}
	}
	return nil
}
