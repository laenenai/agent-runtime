package fsblob

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/apphosttest"
	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

const (
	issuerA = domain.Issuer("https://a.example")
	hashA   = domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111")
	hashB   = domain.SkillHash("sha256:2222222222222222222222222222222222222222222222222222222222222222")
)

// errSimulated is the injected failure of a durability operation. It never
// reaches the caller: fsblob wraps backend failures in blob.ErrUnavailable
// and drops the cause, whose text would carry a path.
var errSimulated = errors.New("simulated sync failure")

// recorder collects the durability operations Put actually runs, while the
// wrappers still perform the real work. Recording happens inside the seam, so
// a Put that skips an operation records nothing and a Put that ignores an
// operation's failure cannot hide it.
type recorder struct {
	events       []string
	syncFileName string
}

func instrument(t *testing.T, store *Store, key blob.Key) *recorder {
	t.Helper()
	rec := &recorder{}
	production := store.ops
	store.ops.mkdir = func(dir string) error {
		err := production.mkdir(dir)
		if err == nil {
			rec.events = append(rec.events, "mkdir "+dir)
		}
		return err
	}
	store.ops.syncDir = func(dir string) error {
		if err := production.syncDir(dir); err != nil {
			return err
		}
		rec.events = append(rec.events, "sync-dir "+dir)
		return nil
	}
	store.ops.syncFile = func(file *os.File) error {
		if err := production.syncFile(file); err != nil {
			return err
		}
		rec.syncFileName = file.Name()
		rec.events = append(rec.events, "sync-file")
		// The file sync must happen before the rename: at this moment the
		// destination must not exist.
		if _, err := store.root.Stat(key.String()); !errors.Is(err, fs.ErrNotExist) {
			t.Errorf("the destination existed before the rename")
		}
		return nil
	}
	return rec
}

// assertSyncedTempFile checks that syncFile ran on the temporary object of
// key, not on the destination: os.Root reports a file's name as the root
// joined with the name it was opened under, so the temporary name contains
// the destination as a prefix.
func assertSyncedTempFile(t *testing.T, rec *recorder, key blob.Key) {
	t.Helper()
	if !strings.Contains(rec.syncFileName, key.String()+".tmp-") {
		t.Errorf("syncFile ran on %q, want the temporary object of %q", rec.syncFileName, key.String())
	}
}

// assertErrorHidesCanaries checks that a store failure carries none of the
// given values in any rendering. The canaries are storage internals: the
// root directory, the temporary object a failed Put used, and the key in its
// path and hex forms.
func assertErrorHidesCanaries(t *testing.T, err error, canaries ...string) {
	t.Helper()
	for _, canary := range canaries {
		apphosttest.NoSecretLeaksInAnyRendering(t, err, []byte(canary))
	}
}

// TestFsblobPutSyncProtocol pins the durability protocol over the operations
// themselves: every directory Put creates is followed by a sync of its
// parent, and the file is synced before the rename that moves it into place.
// Publish stores the blob before the registry record, so a power loss between
// the two must never leave a durable record pointing at a lost or empty
// object.
func TestFsblobPutSyncProtocol(t *testing.T) {
	t.Run("FreshStore", func(t *testing.T) {
		store, err := New(t.TempDir())
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		key := blob.KeyFor(issuerA, hashA)
		parent := path.Dir(key.String())
		rec := instrument(t, store, key)
		if err := store.Put(context.Background(), key, []byte("bundle")); err != nil {
			t.Fatalf("Put(): %v", err)
		}
		want := []string{
			"mkdir bundles", "sync-dir .",
			"mkdir bundles/v1", "sync-dir bundles",
			"mkdir " + parent, "sync-dir bundles/v1",
			"sync-file",
			"sync-dir " + parent,
		}
		if !reflect.DeepEqual(rec.events, want) {
			t.Fatalf("fresh Put protocol = %v, want %v", rec.events, want)
		}
		assertSyncedTempFile(t, rec, key)
	})
	t.Run("WarmStore", func(t *testing.T) {
		store, err := New(t.TempDir())
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		if err := store.Put(context.Background(), blob.KeyFor(issuerA, hashA), []byte("first")); err != nil {
			t.Fatalf("warm-up Put(): %v", err)
		}
		key := blob.KeyFor(issuerA, hashB)
		rec := instrument(t, store, key)
		if err := store.Put(context.Background(), key, []byte("second")); err != nil {
			t.Fatalf("Put(): %v", err)
		}
		want := []string{"sync-file", "sync-dir " + path.Dir(key.String())}
		if !reflect.DeepEqual(rec.events, want) {
			t.Fatalf("warm Put protocol = %v, want %v", rec.events, want)
		}
		assertSyncedTempFile(t, rec, key)
	})
}

// TestFsblobPutSyncFileFailure pins that a failed file sync fails the Put,
// leaves nothing at the destination, cleans up the temporary object, and
// carries none of the storage internals it ran over.
func TestFsblobPutSyncFileFailure(t *testing.T) {
	dir := t.TempDir()
	store, err := New(dir)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	key := blob.KeyFor(issuerA, hashA)
	var tempName string
	store.ops.syncFile = func(file *os.File) error {
		tempName = file.Name()
		return errSimulated
	}
	err = store.Put(context.Background(), key, []byte("bundle"))
	if !errors.Is(err, blob.ErrUnavailable) {
		t.Fatalf("Put() error = %v, want ErrUnavailable", err)
	}
	if tempName == "" {
		t.Fatal("the failed Put never synced a temporary object")
	}
	if _, err := store.Get(context.Background(), key); !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("something exists at the destination key: %v", err)
	}
	var leftovers []string
	if err := filepath.WalkDir(dir, func(name string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if !d.IsDir() && strings.Contains(path.Base(name), ".tmp-") {
			leftovers = append(leftovers, name)
		}
		return nil
	}); err != nil {
		t.Fatalf("walk store directory: %v", err)
	}
	if len(leftovers) != 0 {
		t.Errorf("a failed Put left temporary objects behind: %v", leftovers)
	}
	assertErrorHidesCanaries(t, err,
		dir,
		tempName,
		strings.TrimPrefix(tempName, dir+"/"),
		key.String(),
		hashA.Hex(),
	)
}

// TestFsblobPutSyncDirFailureAfterRename pins that a failed directory sync
// after the rename fails the Put but leaves the object in place: it is
// content-addressed, so a later Get still serves it and a later Put keeps it.
// The failure's text carries none of the storage internals it ran over.
func TestFsblobPutSyncDirFailureAfterRename(t *testing.T) {
	dir := t.TempDir()
	store, err := New(dir)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	if err := store.Put(context.Background(), blob.KeyFor(issuerA, hashA), []byte("first")); err != nil {
		t.Fatalf("warm-up Put(): %v", err)
	}
	// Record the temporary object the next Put uses; the failing directory
	// sync is the only one left for it (the directories exist).
	productionSyncFile := store.ops.syncFile
	var tempName string
	store.ops.syncFile = func(file *os.File) error {
		tempName = file.Name()
		return productionSyncFile(file)
	}
	store.ops.syncDir = func(string) error { return errSimulated }
	key := blob.KeyFor(issuerA, hashB)
	putErr := store.Put(context.Background(), key, []byte("second"))
	if putErr == nil || !errors.Is(putErr, blob.ErrUnavailable) {
		t.Fatalf("Put() error = %v, want an ErrUnavailable-wrapped failure", putErr)
	}
	if tempName == "" {
		t.Fatal("the failed Put never synced a temporary object")
	}
	got, err := store.Get(context.Background(), key)
	if err != nil || string(got) != "second" {
		t.Fatalf("Get() = %q, %v; the object did not stay in place", got, err)
	}
	assertErrorHidesCanaries(t, putErr,
		dir,
		tempName,
		strings.TrimPrefix(tempName, dir+"/"),
		key.String(),
		hashB.Hex(),
	)
}

// TestFsblobGetUnreadableRootHidesPaths pins that a filesystem failure during
// a Get maps to ErrUnavailable and discloses neither the root directory nor
// the key.
func TestFsblobGetUnreadableRootHidesPaths(t *testing.T) {
	dir := t.TempDir()
	store, err := New(dir)
	if err != nil {
		t.Fatalf("New(): %v", err)
	}
	key := blob.KeyFor(issuerA, hashA)
	if err := store.Put(context.Background(), key, []byte("bundle")); err != nil {
		t.Fatalf("warm-up Put(): %v", err)
	}
	t.Cleanup(func() {
		// #nosec G302 -- 0700 is t.TempDir's own directory mode, restored so
		// the test's cleanup can remove the tree.
		_ = os.Chmod(dir, 0o700)
	})
	if err := os.Chmod(dir, 0o000); err != nil {
		t.Fatalf("make the root unreadable: %v", err)
	}
	_, getErr := store.Get(context.Background(), key)
	if !errors.Is(getErr, blob.ErrUnavailable) {
		t.Fatalf("Get() error = %v, want ErrUnavailable", getErr)
	}
	assertErrorHidesCanaries(t, getErr, dir, key.String(), hashA.Hex())
}
