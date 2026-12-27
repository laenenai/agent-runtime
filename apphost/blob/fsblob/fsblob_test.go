package fsblob_test

import (
	"context"
	"os"
	"path/filepath"
	"reflect"
	"testing"

	"github.com/laenenai/agent-runtime/apphost/blob"
	"github.com/laenenai/agent-runtime/apphost/blob/blobtest"
	"github.com/laenenai/agent-runtime/apphost/blob/fsblob"
	"github.com/laenenai/agent-runtime/apphost/domain"
)

const (
	issuerA = domain.Issuer("https://a.example")
	hashA   = domain.SkillHash("sha256:1111111111111111111111111111111111111111111111111111111111111111")
)

// TestFsblobConforms runs the blob conformance suite against a fresh
// directory per subtest. The raw writer places by hand the oversize file the
// store's own Put would refuse.
func TestFsblobConforms(t *testing.T) {
	var dir string
	blobtest.RunBlobSuite(t, func(t *testing.T) blob.Store {
		dir = t.TempDir()
		store, err := fsblob.New(dir)
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		return store
	}, blobtest.WithRawWrite(func(t *testing.T, _ blob.Store, k blob.Key, data []byte) {
		t.Helper()
		name := filepath.Join(dir, filepath.FromSlash(k.String()))
		if err := os.MkdirAll(filepath.Dir(name), 0o700); err != nil {
			t.Fatalf("raw write: %v", err)
		}
		if err := os.WriteFile(name, data, 0o600); err != nil {
			t.Fatalf("raw write: %v", err)
		}
	}))
}

// TestFsblobRefusesEscape pins the two halves of the fs store's containment:
// a key with a path traversal cannot be constructed from outside the blob
// package, and a symlinked subdirectory cannot carry a path out of the root.
func TestFsblobRefusesEscape(t *testing.T) {
	t.Run("KeyFieldsUnexported", func(t *testing.T) {
		keyType := reflect.TypeFor[blob.Key]()
		if keyType.NumField() == 0 {
			t.Fatal("blob.Key has no fields")
		}
		for i := range keyType.NumField() {
			if keyType.Field(i).PkgPath == "" {
				t.Errorf("blob.Key field %s is exported: a caller could hand-build a traversal key", keyType.Field(i).Name)
			}
		}
	})
	t.Run("SymlinkedSubdirectoryRefused", func(t *testing.T) {
		root := t.TempDir()
		outside := t.TempDir()
		if err := os.Symlink(outside, filepath.Join(root, "bundles")); err != nil {
			t.Fatal(err)
		}
		store, err := fsblob.New(root)
		if err != nil {
			t.Fatalf("New(): %v", err)
		}
		key := blob.KeyFor(issuerA, hashA)
		if err := store.Put(context.Background(), key, []byte("bundle")); err == nil {
			t.Error("Put followed a symlink out of the root")
		}
		if _, err := store.Get(context.Background(), key); err == nil {
			t.Error("Get followed a symlink out of the root")
		}
		escaped, err := os.ReadDir(outside)
		if err != nil {
			t.Fatal(err)
		}
		if len(escaped) != 0 {
			t.Errorf("%d entries escaped the root through the symlink", len(escaped))
		}
	})
}
