package cmdjournal_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/cmdjournal"
	"github.com/laenenai/agent-runtime/internal/keyring"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// testEnvelope builds a compact-JWS-shaped signed command envelope. The journal
// does not verify signatures; it checks that only signed command envelopes can
// be stored, so the header's typ is the part these tests exercise.
func testEnvelope(t *testing.T, typ, payload string) string {
	t.Helper()
	header, err := json.Marshal(map[string]string{
		"alg": "ES256",
		"typ": typ,
		"kid": "test-key",
	})
	if err != nil {
		t.Fatalf("marshal header: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(header) + "." +
		base64.RawURLEncoding.EncodeToString([]byte(payload)) + "." +
		base64.RawURLEncoding.EncodeToString([]byte("signature"))
}

// envelopePayload decodes the payload segment of a test envelope.
func envelopePayload(t *testing.T, envelope string) string {
	t.Helper()
	parts := strings.Split(envelope, ".")
	if len(parts) != 3 {
		t.Fatalf("envelope %q is not a compact JWS", envelope)
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		t.Fatalf("decode payload of %q: %v", envelope, err)
	}
	return string(payload)
}

// newTestJournal opens a journal against a fresh in-process NATS server and
// key manager. now == nil means the real clock.
func newTestJournal(t *testing.T, now func() time.Time, retention time.Duration) (context.Context, jetstream.JetStream, *cmdjournal.Journal, keyring.KeyManager) {
	t.Helper()
	_, js := testenv.NATS(t)
	km := testenv.Keys(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	j, err := cmdjournal.Open(ctx, js, km, cmdjournal.Config{Now: now, Retention: retention})
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	return ctx, js, j, km
}

// rawJournalKV opens the journal's KV bucket directly, so a test can inspect
// what bytes reached storage and simulate copies surviving erasure.
func rawJournalKV(ctx context.Context, t *testing.T, js jetstream.JetStream) jetstream.KeyValue {
	t.Helper()
	kv, err := js.KeyValue(ctx, cmdjournal.Bucket)
	if err != nil {
		t.Fatalf("open raw journal bucket: %v", err)
	}
	return kv
}

// tenantKeys returns every raw KV key under the tenant prefix.
func tenantKeys(ctx context.Context, t *testing.T, js jetstream.JetStream, tenant tenancy.Key) []string {
	t.Helper()
	kv := rawJournalKV(ctx, t, js)
	keys, err := kv.Keys(ctx)
	if errors.Is(err, jetstream.ErrNoKeysFound) {
		return nil
	}
	if err != nil {
		t.Fatalf("list raw journal keys: %v", err)
	}
	prefix := "t." + tenant.String() + "."
	var out []string
	for _, key := range keys {
		if strings.HasPrefix(key, prefix) {
			out = append(out, key)
		}
	}
	return out
}

// entryKeys filters out the DEK marker records and leaves the command entries.
func entryKeys(ctx context.Context, t *testing.T, js jetstream.JetStream, tenant tenancy.Key) []string {
	t.Helper()
	var out []string
	for _, key := range tenantKeys(ctx, t, js, tenant) {
		if !strings.HasSuffix(key, "dek") {
			out = append(out, key)
		}
	}
	return out
}

// personHash mirrors the journal's person address derivation in test assertions.
func personHash(person string) string {
	sum := sha256.Sum256([]byte(person))
	return hex.EncodeToString(sum[:])
}

// TestJournalHoldsOnlyEnvelopes proves the journal accepts the signed command
// envelopes the runtime applies and refuses anything else, and that the sealed
// storage never contains plaintext envelope content.
func TestJournalHoldsOnlyEnvelopes(t *testing.T) {
	t.Parallel()
	ctx, js, j, _ := newTestJournal(t, nil, 0)
	tenant := tenancy.KeyFor("https://app.test", "t1")
	const payloadValue = "do-not-store-this-settings-value"

	commands := []struct {
		typ     string
		payload string
		person  string
	}{
		{"app-thread-settings+jwt", `{"settings_version":1,"ctx":"` + payloadValue + `"}`, ""},
		{"app-control+jwt", `{"action":"stop","reason":"` + payloadValue + `"}`, ""},
		{"app-approval+jwt", `{"approved":true,"note":"` + payloadValue + `"}`, "idn_p1"},
		{"app-connection+jwt", `{"connection_id":"` + payloadValue + `"}`, "idn_p1"},
		{"app-connect-confirm+jwt", `{"decision":"confirm","nonce":"` + payloadValue + `"}`, "idn_p1"},
	}
	var want []string
	for _, c := range commands {
		env := testEnvelope(t, c.typ, c.payload)
		if err := j.Append(ctx, tenant, env, c.person); err != nil {
			t.Fatalf("append %s: %v", c.typ, err)
		}
		want = append(want, env)
	}

	got, err := j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	var gotEnvelopes []string
	for _, e := range got {
		gotEnvelopes = append(gotEnvelopes, e.Envelope)
	}
	if !reflect.DeepEqual(gotEnvelopes, want) {
		t.Errorf("replayed envelopes = %v, want %v", gotEnvelopes, want)
	}

	kv := rawJournalKV(ctx, t, js)
	keys, err := kv.Keys(ctx)
	if err != nil {
		t.Fatalf("list raw keys: %v", err)
	}
	for _, key := range keys {
		entry, err := kv.Get(ctx, key)
		if err != nil {
			t.Fatalf("get raw key %q: %v", key, err)
		}
		if bytes.Contains(entry.Value(), []byte(payloadValue)) {
			t.Errorf("raw journal value for %q contains the envelope plaintext", key)
		}
		if bytes.Contains(entry.Value(), []byte("idn_p1")) {
			t.Errorf("raw journal value for %q contains the person id", key)
		}
	}

	refused := []struct {
		name string
		raw  string
	}{
		{"plain text", "the user wrote this message"},
		{"json content", `{"messages":[{"content":"hi"}]}`},
		{"message token", testEnvelope(t, "app-message+jwt", `{"jti":"j1"}`)},
		{"job document", testEnvelope(t, "app-job+jwt", `{"job_id":"j1"}`)},
		{"not a compact jws", "a.b.c"},
		{"bad base64", "!!.!!.!!"},
		{"empty", ""},
	}
	for _, tc := range refused {
		if err := j.Append(ctx, tenant, tc.raw, ""); err == nil {
			t.Errorf("Append(%s) succeeded, want a refusal", tc.name)
		}
	}

	good := testEnvelope(t, "app-control+jwt", `{}`)
	if err := j.Append(ctx, tenancy.Key{}, good, ""); err == nil {
		t.Error("Append accepted a zero tenant key")
	}
	if err := j.Append(ctx, tenant, good, "person/with/slash"); err == nil {
		t.Error("Append accepted a malformed person id")
	}

	got, err = j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay after refusals: %v", err)
	}
	if len(got) != len(want) {
		t.Errorf("replayed %d entries after refusals, want %d", len(got), len(want))
	}
}

// recordingKeys wraps a key manager and records the KEK ids the journal mints
// and destroys, so a test can prove the journal key and the per-person sub-key
// ids are distinct.
type recordingKeys struct {
	keyring.KeyManager
	mu        sync.Mutex
	generated []keyring.KEKID
	destroyed []keyring.KEKID
}

func (r *recordingKeys) GenerateDEK(ctx context.Context, kekID keyring.KEKID, keyID keyring.KeyID) (keyring.DEK, keyring.WrappedDEK, error) {
	r.mu.Lock()
	r.generated = append(r.generated, kekID)
	r.mu.Unlock()
	return r.KeyManager.GenerateDEK(ctx, kekID, keyID)
}

func (r *recordingKeys) DestroyKEK(ctx context.Context, kekID keyring.KEKID) error {
	r.mu.Lock()
	r.destroyed = append(r.destroyed, kekID)
	r.mu.Unlock()
	return r.KeyManager.DestroyKEK(ctx, kekID)
}

// TestJournalKeyIDsDoNotCollide proves the journal's own tenant key and the
// per-person sub-key are distinct from each other and from the workspace KEK.
func TestJournalKeyIDsDoNotCollide(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	km := &recordingKeys{KeyManager: testenv.Keys(t)}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	t.Cleanup(cancel)
	j, err := cmdjournal.Open(ctx, js, km, cmdjournal.Config{})
	if err != nil {
		t.Fatalf("open journal: %v", err)
	}
	tenant := tenancy.KeyFor("https://app.test", "t1")
	const person = "idn_person_a"

	if err := j.Append(ctx, tenant, testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1}`), ""); err != nil {
		t.Fatalf("append tenant entry: %v", err)
	}
	if err := j.Append(ctx, tenant, testEnvelope(t, "app-control+jwt", `{"action":"erase_subject","person":"`+person+`"}`), person); err != nil {
		t.Fatalf("append person entry: %v", err)
	}

	km.mu.Lock()
	generated := append([]keyring.KEKID(nil), km.generated...)
	km.mu.Unlock()
	if len(generated) != 2 {
		t.Fatalf("generated KEK ids = %v, want 2", generated)
	}
	wantTenant := keyring.KEKID("agent-runtime-journal-t-" + tenant.String())
	wantPerson := keyring.KEKID("agent-runtime-journal-p-" + tenant.String() + "-" + personHash(person))
	if generated[0] != wantTenant {
		t.Errorf("tenant journal KEK id = %q, want %q", generated[0], wantTenant)
	}
	if generated[1] != wantPerson {
		t.Errorf("person sub-key KEK id = %q, want %q", generated[1], wantPerson)
	}
	if generated[0] == generated[1] {
		t.Errorf("tenant journal KEK id and person sub-key KEK id collide at %q", generated[0])
	}
	if generated[0] == natsx.WorkspaceKEKID(tenant) || generated[1] == natsx.WorkspaceKEKID(tenant) {
		t.Errorf("a journal KEK id collides with the workspace KEK %q", natsx.WorkspaceKEKID(tenant))
	}

	if err := j.ErasePerson(ctx, tenant, person); err != nil {
		t.Fatalf("erase person: %v", err)
	}
	km.mu.Lock()
	destroyed := append([]keyring.KEKID(nil), km.destroyed...)
	km.mu.Unlock()
	if len(destroyed) != 1 || destroyed[0] != wantPerson {
		t.Errorf("destroyed KEK ids = %v, want only the person sub-key %q", destroyed, wantPerson)
	}
}

// TestJournalSealedPerTenant proves entries are sealed per tenant: one tenant's
// ciphertext cannot be replayed as another's, and erasing one tenant leaves the
// other readable.
func TestJournalSealedPerTenant(t *testing.T) {
	t.Parallel()
	ctx, js, j, _ := newTestJournal(t, nil, 0)
	t1 := tenancy.KeyFor("https://app.test", "t1")
	t2 := tenancy.KeyFor("https://app.test", "t2")
	const (
		secret1 = "tenant-one-settings-secret"
		secret2 = "tenant-two-settings-secret"
	)

	e1 := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1,"ctx":"`+secret1+`"}`)
	e2 := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1,"ctx":"`+secret2+`"}`)
	if err := j.Append(ctx, t1, e1, ""); err != nil {
		t.Fatalf("append t1: %v", err)
	}
	if err := j.Append(ctx, t2, e2, ""); err != nil {
		t.Fatalf("append t2: %v", err)
	}

	r1, err := j.Replay(ctx, t1, time.Time{})
	if err != nil {
		t.Fatalf("replay t1: %v", err)
	}
	r2, err := j.Replay(ctx, t2, time.Time{})
	if err != nil {
		t.Fatalf("replay t2: %v", err)
	}
	if len(r1) != 1 || r1[0].Envelope != e1 {
		t.Errorf("t1 replay = %+v, want only its own envelope", r1)
	}
	if len(r2) != 1 || r2[0].Envelope != e2 {
		t.Errorf("t2 replay = %+v, want only its own envelope", r2)
	}

	kv := rawJournalKV(ctx, t, js)
	for _, key := range tenantKeys(ctx, t, js, t1) {
		entry, err := kv.Get(ctx, key)
		if err != nil {
			t.Fatalf("get t1 key %q: %v", key, err)
		}
		if bytes.Contains(entry.Value(), []byte(secret1)) {
			t.Errorf("t1 raw value for %q contains t1's plaintext", key)
		}
	}
	for _, key := range tenantKeys(ctx, t, js, t2) {
		entry, err := kv.Get(ctx, key)
		if err != nil {
			t.Fatalf("get t2 key %q: %v", key, err)
		}
		if bytes.Contains(entry.Value(), []byte(secret2)) {
			t.Errorf("t2 raw value for %q contains t2's plaintext", key)
		}
	}

	// Relocate t1's sealed entry under a t2 entry key: the address binding and
	// the per-tenant DEK must refuse it rather than return t1's command as t2's.
	t1Entries := entryKeys(ctx, t, js, t1)
	if len(t1Entries) != 1 {
		t.Fatalf("t1 entry keys = %v, want 1", t1Entries)
	}
	moved, err := kv.Get(ctx, t1Entries[0])
	if err != nil {
		t.Fatalf("read t1 entry: %v", err)
	}
	relocatedKey := "t." + t2.String() + ".e.relocated"
	if _, err := kv.Put(ctx, relocatedKey, moved.Value()); err != nil {
		t.Fatalf("relocate entry: %v", err)
	}
	got, err := j.Replay(ctx, t2, time.Time{})
	if err == nil {
		for _, e := range got {
			if e.Envelope == e1 {
				t.Error("a t1 entry sealed under t1's key replayed as t2's")
			}
		}
	}
	if err := kv.Purge(ctx, relocatedKey); err != nil && !errors.Is(err, jetstream.ErrKeyNotFound) {
		t.Fatalf("purge relocated entry: %v", err)
	}

	if err := j.EraseTenant(ctx, t1); err != nil {
		t.Fatalf("erase t1: %v", err)
	}
	if got, err := j.Replay(ctx, t1, time.Time{}); err != nil {
		t.Fatalf("replay erased t1: %v", err)
	} else if len(got) != 0 {
		t.Errorf("erased t1 replay = %+v, want empty", got)
	}
	got, err = j.Replay(ctx, t2, time.Time{})
	if err != nil {
		t.Fatalf("replay t2 after erasing t1: %v", err)
	}
	if len(got) != 1 || got[0].Envelope != e2 {
		t.Errorf("t2 replay after erasing t1 = %+v, want only t2's envelope", got)
	}
}

// TestEraseSubjectErasesOnlyThatPerson proves erase_subject erases one person's
// entries and sub-key, leaves the tenant's and other persons' entries readable,
// and crypto-erases copies that remain.
func TestEraseSubjectErasesOnlyThatPerson(t *testing.T) {
	t.Parallel()
	ctx, js, j, _ := newTestJournal(t, nil, 0)
	tenant := tenancy.KeyFor("https://app.test", "t1")
	const (
		personA = "idn_person_a"
		personB = "idn_person_b"
	)

	tenantEnv := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1}`)
	personAEnv := testEnvelope(t, "app-control+jwt", `{"action":"erase_subject","person":"`+personA+`"}`)
	personBEnv := testEnvelope(t, "app-connection+jwt", `{"person":"`+personB+`"}`)
	if err := j.Append(ctx, tenant, tenantEnv, ""); err != nil {
		t.Fatalf("append tenant entry: %v", err)
	}
	if err := j.Append(ctx, tenant, personAEnv, personA); err != nil {
		t.Fatalf("append person A entry: %v", err)
	}
	if err := j.Append(ctx, tenant, personBEnv, personB); err != nil {
		t.Fatalf("append person B entry: %v", err)
	}

	kv := rawJournalKV(ctx, t, js)
	aPrefix := "t." + tenant.String() + ".p." + personHash(personA) + "."
	snapshot := make(map[string][]byte)
	for _, key := range tenantKeys(ctx, t, js, tenant) {
		if strings.HasPrefix(key, aPrefix) {
			entry, err := kv.Get(ctx, key)
			if err != nil {
				t.Fatalf("snapshot %q: %v", key, err)
			}
			snapshot[key] = append([]byte(nil), entry.Value()...)
		}
	}
	if len(snapshot) == 0 {
		t.Fatal("no person A keys were written")
	}

	if err := j.ErasePerson(ctx, tenant, personA); err != nil {
		t.Fatalf("erase person A: %v", err)
	}

	got, err := j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay after erasing person A: %v", err)
	}
	var envelopes []string
	for _, e := range got {
		envelopes = append(envelopes, e.Envelope)
	}
	want := []string{tenantEnv, personBEnv}
	if !reflect.DeepEqual(envelopes, want) {
		t.Errorf("replay = %v, want %v", envelopes, want)
	}
	for _, key := range tenantKeys(ctx, t, js, tenant) {
		if strings.HasPrefix(key, aPrefix) {
			t.Errorf("person A key %q survived erase_subject", key)
		}
	}
	if keys := entryKeys(ctx, t, js, tenant); len(keys) != 2 {
		t.Errorf("entry keys = %v, want 2 (tenant and person B)", keys)
	}

	// Put the pre-erasure copies back: the destroyed person key must leave them
	// unreadable, and the other entries must still replay.
	for key, value := range snapshot {
		if _, err := kv.Put(ctx, key, value); err != nil {
			t.Fatalf("restore copy %q: %v", key, err)
		}
	}
	got, err = j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay with stale person A copy: %v", err)
	}
	envelopes = nil
	for _, e := range got {
		envelopes = append(envelopes, e.Envelope)
	}
	if !reflect.DeepEqual(envelopes, want) {
		t.Errorf("replay with stale person A copy = %v, want %v", envelopes, want)
	}

	if err := j.ErasePerson(ctx, tenant, personA); err != nil {
		t.Fatalf("second erase person A: %v", err)
	}
}

// TestOffboardTenantLeavesNothingReadable proves offboarding destroys the
// tenant's journal keys and entries so no copy of an entry remains readable,
// while another tenant is unaffected.
func TestOffboardTenantLeavesNothingReadable(t *testing.T) {
	t.Parallel()
	ctx, js, j, km := newTestJournal(t, nil, 0)
	t1 := tenancy.KeyFor("https://app.test", "t1")
	t2 := tenancy.KeyFor("https://app.test", "t2")
	const person = "idn_person_a"

	workspace, err := natsx.WorkspaceBucket(ctx, js, t1, km)
	if err != nil {
		t.Fatalf("open workspace: %v", err)
	}
	if _, err := workspace.Put(ctx, t1, "th1", "artifacts/x.txt", strings.NewReader("workspace data")); err != nil {
		t.Fatalf("put workspace object: %v", err)
	}

	tenantEnv := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1}`)
	personEnv := testEnvelope(t, "app-control+jwt", `{"action":"erase_subject","person":"`+person+`"}`)
	otherEnv := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1}`)
	if err := j.Append(ctx, t1, tenantEnv, ""); err != nil {
		t.Fatalf("append t1 tenant entry: %v", err)
	}
	if err := j.Append(ctx, t1, personEnv, person); err != nil {
		t.Fatalf("append t1 person entry: %v", err)
	}
	if err := j.Append(ctx, t2, otherEnv, ""); err != nil {
		t.Fatalf("append t2 entry: %v", err)
	}

	kv := rawJournalKV(ctx, t, js)
	snapshot := make(map[string][]byte)
	for _, key := range tenantKeys(ctx, t, js, t1) {
		entry, err := kv.Get(ctx, key)
		if err != nil {
			t.Fatalf("snapshot %q: %v", key, err)
		}
		snapshot[key] = append([]byte(nil), entry.Value()...)
	}
	if len(snapshot) == 0 {
		t.Fatal("no t1 keys were written")
	}

	if err := j.EraseTenant(ctx, t1); err != nil {
		t.Fatalf("erase tenant: %v", err)
	}

	// EraseTenant owns the journal's keys only; the shared workspace KEK must
	// still exist and its objects must stay readable.
	lister, ok := km.(keyring.KEKVersionLister)
	if !ok {
		t.Fatal("key manager does not expose CurrentKEKVersion")
	}
	if _, err := lister.CurrentKEKVersion(ctx, natsx.WorkspaceKEKID(t1)); err != nil {
		t.Errorf("workspace KEK is gone after EraseTenant: %v", err)
	}
	reopened, err := natsx.WorkspaceBucket(ctx, js, t1, km)
	if err != nil {
		t.Fatalf("reopen workspace after EraseTenant: %v", err)
	}
	rc, err := reopened.Get(ctx, t1, "th1", "artifacts/x.txt")
	if err != nil {
		t.Fatalf("workspace object unreadable after EraseTenant: %v", err)
	}
	data, readErr := io.ReadAll(rc)
	closeErr := rc.Close()
	if readErr != nil {
		t.Fatalf("read workspace object after EraseTenant: %v", readErr)
	}
	if closeErr != nil {
		t.Fatalf("close workspace object after EraseTenant: %v", closeErr)
	}
	if string(data) != "workspace data" {
		t.Errorf("workspace data = %q after EraseTenant, want it intact", data)
	}

	if got, err := j.Replay(ctx, t1, time.Time{}); err != nil {
		t.Fatalf("replay erased tenant: %v", err)
	} else if len(got) != 0 {
		t.Errorf("erased tenant replay = %+v, want empty", got)
	}
	if keys := tenantKeys(ctx, t, js, t1); len(keys) != 0 {
		t.Errorf("erased tenant keys = %v, want none", keys)
	}

	// Restoring copies of the purged entries must still read nothing.
	for key, value := range snapshot {
		if _, err := kv.Put(ctx, key, value); err != nil {
			t.Fatalf("restore copy %q: %v", key, err)
		}
	}
	if got, err := j.Replay(ctx, t1, time.Time{}); err != nil {
		t.Fatalf("replay restored copies: %v", err)
	} else if len(got) != 0 {
		t.Errorf("restored copies replay = %+v, want empty", got)
	}

	// An offboarded tenant cannot create a fresh key under its destroyed KEK.
	if err := j.Append(ctx, t1, tenantEnv, ""); err == nil {
		t.Error("Append after EraseTenant succeeded for tenant scope")
	}
	if err := j.Append(ctx, t1, personEnv, person); err == nil {
		t.Error("Append after EraseTenant succeeded for person scope")
	}

	got, err := j.Replay(ctx, t2, time.Time{})
	if err != nil {
		t.Fatalf("replay other tenant: %v", err)
	}
	if len(got) != 1 || got[0].Envelope != otherEnv {
		t.Errorf("other tenant replay = %+v, want its own envelope", got)
	}
}

// TestJournalRetention31Days proves entries older than 31 days are deleted while
// entries at or within 31 days stay readable.
func TestJournalRetention31Days(t *testing.T) {
	t.Parallel()
	if cmdjournal.DefaultRetention != 31*24*time.Hour {
		t.Fatalf("DefaultRetention = %s, want 31 days", cmdjournal.DefaultRetention)
	}
	var mu sync.Mutex
	clock := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(d)
	}

	ctx, js, j, _ := newTestJournal(t, now, 0)
	tenant := tenancy.KeyFor("https://app.test", "t1")
	oldEnv := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1}`)
	if err := j.Append(ctx, tenant, oldEnv, ""); err != nil {
		t.Fatalf("append old entry: %v", err)
	}

	advance(31*24*time.Hour - time.Second)
	got, err := j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay before 31 days: %v", err)
	}
	if len(got) != 1 || got[0].Envelope != oldEnv {
		t.Errorf("before 31 days: replay = %+v, want the old entry", got)
	}

	advance(time.Second) // exactly 31 days old: still retained
	boundaryEnv := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":2}`)
	if err := j.Append(ctx, tenant, boundaryEnv, ""); err != nil {
		t.Fatalf("append boundary entry: %v", err)
	}
	got, err = j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay at 31 days: %v", err)
	}
	if len(got) != 2 {
		t.Errorf("at 31 days: replay has %d entries, want 2", len(got))
	}

	advance(time.Second) // old entry is now older than 31 days
	got, err = j.Replay(ctx, tenant, time.Time{})
	if err != nil {
		t.Fatalf("replay after 31 days: %v", err)
	}
	if len(got) != 1 || got[0].Envelope != boundaryEnv {
		t.Errorf("after 31 days: replay = %+v, want only the newer entry", got)
	}
	if keys := entryKeys(ctx, t, js, tenant); len(keys) != 1 {
		t.Errorf("entry keys = %v, want 1 after retention pruned the old entry", keys)
	}
}

// restoreStore is a stub of the restorable store the restore sweep applies
// commands to. It refuses to serve until the sweep has replayed the journal,
// which is the JRN-5 ordering rule.
type restoreStore struct {
	mu      sync.Mutex
	swept   bool
	applied []int
}

func (s *restoreStore) apply(t *testing.T, envelope string) {
	t.Helper()
	var payload struct {
		SettingsVersion int `json:"settings_version"`
	}
	if err := json.Unmarshal([]byte(envelopePayload(t, envelope)), &payload); err != nil {
		t.Fatalf("decode settings envelope: %v", err)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.applied = append(s.applied, payload.SettingsVersion)
}

func (s *restoreStore) finishSweep() {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.swept = true
}

func (s *restoreStore) serve() ([]int, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]int(nil), s.applied...), s.swept
}

// TestRestoreReplaysJournalFirst proves a restore replays the journal's settings
// commands oldest first before the store serves anything, using the R1 settings
// documents in place of the R3 objects the journal will also hold.
func TestRestoreReplaysJournalFirst(t *testing.T) {
	t.Parallel()
	var mu sync.Mutex
	clock := time.Date(2026, 2, 1, 0, 0, 0, 0, time.UTC)
	now := func() time.Time {
		mu.Lock()
		defer mu.Unlock()
		return clock
	}
	advance := func(d time.Duration) {
		mu.Lock()
		defer mu.Unlock()
		clock = clock.Add(d)
	}

	ctx, _, j, _ := newTestJournal(t, now, 0)
	tenant := tenancy.KeyFor("https://app.test", "t1")
	store := &restoreStore{}

	v1 := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":1}`)
	if err := j.Append(ctx, tenant, v1, ""); err != nil {
		t.Fatalf("append v1: %v", err)
	}
	if applied, swept := store.serve(); swept || len(applied) != 0 {
		t.Fatalf("served before the sweep: applied=%v swept=%v", applied, swept)
	}

	advance(time.Hour)
	since := clock
	advance(time.Hour)
	v2 := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":2}`)
	if err := j.Append(ctx, tenant, v2, ""); err != nil {
		t.Fatalf("append v2: %v", err)
	}
	advance(time.Hour)
	v3 := testEnvelope(t, "app-thread-settings+jwt", `{"settings_version":3}`)
	if err := j.Append(ctx, tenant, v3, ""); err != nil {
		t.Fatalf("append v3: %v", err)
	}

	records, err := j.Replay(ctx, tenant, since)
	if err != nil {
		t.Fatalf("replay: %v", err)
	}
	for _, rec := range records {
		store.apply(t, rec.Envelope)
	}
	store.finishSweep()

	applied, swept := store.serve()
	if !swept {
		t.Fatal("the store was not marked swept")
	}
	if want := []int{2, 3}; !reflect.DeepEqual(applied, want) {
		t.Errorf("replayed settings versions = %v, want %v", applied, want)
	}
}
