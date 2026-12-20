package callerauth

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nats-io/nats.go/jetstream"
)

// ReplayStore remembers each accepted jti for ReplayTTL. Claim reports false
// when the jti was already claimed by another invocation. owner is the Restate
// invocation id: a retry of the same invocation that claimed the jti (for
// example after a lost reply) claims it again.
type ReplayStore interface {
	Claim(ctx context.Context, caller Role, aud, jti, owner string) (bool, error)
}

// BucketReplay is the NATS KV bucket of claimed caller jtis.
const BucketReplay = "caller_jti"

// KVReplay is the NATS KV replay store: one key per caller, handler and jti,
// written with Create (which fails when the key exists), expiring after
// ReplayTTL.
type KVReplay struct {
	kv jetstream.KeyValue
}

// OpenReplay opens (creating on first use) the replay bucket.
func OpenReplay(ctx context.Context, js jetstream.JetStream) (*KVReplay, error) {
	if js == nil {
		return nil, errors.New("callerauth: jetstream is required")
	}
	kv, err := js.CreateOrUpdateKeyValue(ctx, jetstream.KeyValueConfig{
		Bucket:   BucketReplay,
		TTL:      ReplayTTL,
		History:  1,
		Storage:  jetstream.FileStorage,
		Replicas: 1,
	})
	if err != nil {
		return nil, fmt.Errorf("callerauth: open %s: %w", BucketReplay, err)
	}
	return &KVReplay{kv: kv}, nil
}

// replayKey is "<caller>.<Service>.<Handler>.<jti>". Every part was validated
// by Check: the role is a known one, aud matches audPattern and jti
// jtiPattern, so the key holds only KV-safe characters.
func replayKey(caller Role, aud, jti string) string {
	key := string(caller) + "." + aud + "." + jti
	out := []byte(key)
	for i := range out {
		if out[i] == '/' {
			out[i] = '.'
		}
	}
	return string(out)
}

// Claim implements ReplayStore.
func (s *KVReplay) Claim(ctx context.Context, caller Role, aud, jti, owner string) (bool, error) {
	key := replayKey(caller, aud, jti)
	if _, err := s.kv.Create(ctx, key, []byte(owner)); err != nil {
		if !errors.Is(err, jetstream.ErrKeyExists) {
			return false, fmt.Errorf("callerauth: claim jti: %w", err)
		}
		entry, gerr := s.kv.Get(ctx, key)
		if gerr != nil {
			return false, fmt.Errorf("callerauth: read claimed jti: %w", gerr)
		}
		return owner != "" && string(entry.Value()) == owner, nil
	}
	return true, nil
}

// MemoryReplay is an in-process replay store for tests and single-process
// development.
type MemoryReplay struct {
	mu   sync.Mutex
	seen map[string]memClaim
	now  func() time.Time
}

type memClaim struct {
	owner   string
	expires time.Time
}

// NewMemoryReplay returns an empty in-memory replay store.
func NewMemoryReplay() *MemoryReplay {
	return &MemoryReplay{seen: map[string]memClaim{}, now: time.Now}
}

// Claim implements ReplayStore.
func (m *MemoryReplay) Claim(_ context.Context, caller Role, aud, jti, owner string) (bool, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	now := m.now()
	for k, c := range m.seen {
		if now.After(c.expires) {
			delete(m.seen, k)
		}
	}
	key := replayKey(caller, aud, jti)
	if c, ok := m.seen[key]; ok {
		return owner != "" && c.owner == owner, nil
	}
	m.seen[key] = memClaim{owner: owner, expires: now.Add(ReplayTTL)}
	return true, nil
}

// Verifier checks a caller token against the registry and the replay store.
type Verifier struct {
	Registry *Registry
	Replay   ReplayStore
	// Now is the clock; nil means time.Now.
	Now func() time.Time
}

// Verify checks token for a call to aud on key with body. owner is the
// invocation that consumes the jti. A replay-store failure is an error (the caller
// retries); every refusal is an Outcome other than OutcomeOK.
func (v *Verifier) Verify(ctx context.Context, token, aud, key string, body []byte, owner string) (Outcome, error) {
	if v == nil || v.Registry.Empty() || v.Replay == nil {
		if token == "" {
			return OutcomeMissing, nil
		}
		return OutcomeInvalid, nil
	}
	now := time.Now
	if v.Now != nil {
		now = v.Now
	}
	checked, outcome := v.Registry.Check(token, aud, key, body, now())
	if outcome != OutcomeOK {
		return outcome, nil
	}
	fresh, err := v.Replay.Claim(ctx, checked.Caller, checked.Aud, checked.JTI, owner)
	if err != nil {
		return "", err
	}
	if !fresh {
		return OutcomeReplay, nil
	}
	return OutcomeOK, nil
}
