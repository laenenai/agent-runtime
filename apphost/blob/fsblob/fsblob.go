// Package fsblob is the filesystem blob.Store for the fs backend: one
// directory tree, contained by os.Root, objects written 0600 below
// directories created 0700. The blobtest suite is the authoritative
// definition of its behavior.
package fsblob

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path"
	"strings"

	"github.com/laenenai/agent-runtime/apphost/blob"
)

var errInvalidKey = errors.New("apphost/blob/fsblob: invalid key")

// ops are the filesystem operations of Put's durability protocol. Production
// wires the real calls; the durability tests replace them with recording or
// failing versions, so a Put that skips an operation, or ignores one's
// failure, fails a test rather than a label the code reports about itself.
type ops struct {
	mkdir    func(dir string) error
	syncFile func(file *os.File) error
	syncDir  func(dir string) error
}

// rootMkdir creates one root-relative directory.
func (s *Store) rootMkdir(dir string) error { return s.root.Mkdir(dir, 0o700) }

// rootSyncFile fsyncs an open file.
func (s *Store) rootSyncFile(file *os.File) error { return file.Sync() }

// rootSyncDir opens one root-relative directory and fsyncs it.
func (s *Store) rootSyncDir(dir string) error {
	d, err := s.root.Open(dir)
	if err != nil {
		return err
	}
	if err := d.Sync(); err != nil {
		_ = d.Close()
		return err
	}
	return d.Close()
}

// Store is a blob.Store rooted at one directory.
type Store struct {
	root *os.Root
	ops  ops
}

// New opens dir as the store's root. Objects never escape it: keys are
// built only by blob.KeyFor, and os.Root refuses any path component that
// leaves the tree, a symlinked subdirectory included.
func New(dir string) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, unavailable("open root")
	}
	store := &Store{root: root}
	store.ops = ops{mkdir: store.rootMkdir, syncFile: store.rootSyncFile, syncDir: store.rootSyncDir}
	return store, nil
}

// unavailable reports a filesystem failure as ErrUnavailable and drops the
// cause on purpose: os errors carry the storage path, which is an app key
// and a digest, not diagnostics.
func unavailable(op string) error {
	return fmt.Errorf("apphost/blob/fsblob: %s: %w", op, blob.ErrUnavailable)
}

// Put stores data under k unless an object is already there: the first
// writer wins and the existing bytes are left as they are. The object is
// written under a private temporary name, fsynced, renamed into place and
// the parent directory fsynced, so no reader ever sees a partial bundle and
// no power loss can leave a registry record pointing at a lost object.
func (s *Store) Put(_ context.Context, k blob.Key, data []byte) error {
	if k == (blob.Key{}) {
		return errInvalidKey
	}
	if len(data) > blob.MaxBundleBytes {
		return blob.ErrTooLarge
	}
	name := k.String()
	_, statErr := s.root.Stat(name)
	if statErr == nil {
		return nil // first writer wins
	}
	if !errors.Is(statErr, fs.ErrNotExist) {
		return unavailable("stat object")
	}
	if err := s.mkdirAllSynced(path.Dir(name)); err != nil {
		return err
	}
	return s.writeDurable(name, data)
}

// mkdirAllSynced creates every missing directory of dir under the root, one
// component at a time, and fsyncs the parent after each creation, so a crash
// cannot lose a directory entry. os.Root.MkdirAll reports nothing about which
// directories it created, so the walk is done here.
func (s *Store) mkdirAllSynced(dir string) error {
	if dir == "" || dir == "." {
		return nil
	}
	prefix := ""
	for _, component := range strings.Split(dir, "/") {
		prefix = path.Join(prefix, component)
		if err := s.ops.mkdir(prefix); err != nil {
			if !errors.Is(err, fs.ErrExist) {
				return unavailable("make directory")
			}
			continue // already present: nothing was created, nothing to sync
		}
		if err := s.ops.syncDir(path.Dir(prefix)); err != nil {
			return unavailable("sync directory")
		}
	}
	return nil
}

// writeDurable writes data under a fresh temporary name and moves it into
// place with the crash protocol: the file is fsynced before the rename, and
// the parent directory after it.
func (s *Store) writeDurable(name string, data []byte) error {
	for range 16 {
		var suffix [4]byte
		if _, err := rand.Read(suffix[:]); err != nil {
			return err
		}
		tmp := name + ".tmp-" + hex.EncodeToString(suffix[:])
		file, err := s.root.OpenFile(tmp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if errors.Is(err, fs.ErrExist) {
			continue
		}
		if err != nil {
			return unavailable("create object")
		}
		if _, err := file.Write(data); err != nil {
			_ = file.Close()
			_ = s.root.Remove(tmp)
			return unavailable("write object")
		}
		if err := s.ops.syncFile(file); err != nil {
			_ = file.Close()
			_ = s.root.Remove(tmp)
			return unavailable("sync object")
		}
		if err := file.Close(); err != nil {
			_ = s.root.Remove(tmp)
			return unavailable("close object")
		}
		if err := s.root.Rename(tmp, name); err != nil {
			_ = s.root.Remove(tmp)
			return unavailable("rename object")
		}
		if err := s.ops.syncDir(path.Dir(name)); err != nil {
			// The object is in place and content-addressed, so only its
			// durability is unknown; the next Put of this key keeps it (first
			// writer wins). Report the failure and leave the object.
			return unavailable("sync directory")
		}
		return nil
	}
	return errors.New("apphost/blob/fsblob: no free temporary object name")
}

// Get returns the bytes under k, reading at most MaxBundleBytes+1: a larger
// object is ErrTooLarge, a missing one ErrNotFound.
func (s *Store) Get(_ context.Context, k blob.Key) ([]byte, error) {
	if k == (blob.Key{}) {
		return nil, errInvalidKey
	}
	file, err := s.root.Open(k.String())
	if err != nil {
		if errors.Is(err, fs.ErrNotExist) {
			return nil, blob.ErrNotFound
		}
		return nil, unavailable("open object")
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, blob.MaxBundleBytes+1))
	if err != nil {
		return nil, unavailable("read object")
	}
	if len(data) > blob.MaxBundleBytes {
		return nil, blob.ErrTooLarge
	}
	return data, nil
}

// Ping reports that the root is still open.
func (s *Store) Ping(context.Context) error {
	if _, err := s.root.Stat("."); err != nil {
		return unavailable("stat root")
	}
	return nil
}
