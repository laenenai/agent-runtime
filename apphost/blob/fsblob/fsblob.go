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
	"io"
	"io/fs"
	"os"
	"path"

	"github.com/laenenai/agent-runtime/apphost/blob"
)

var errInvalidKey = errors.New("apphost/blob/fsblob: invalid key")

// Store is a blob.Store rooted at one directory.
type Store struct{ root *os.Root }

// New opens dir as the store's root. Objects never escape it: keys are
// built only by blob.KeyFor, and os.Root refuses any path component that
// leaves the tree, a symlinked subdirectory included.
func New(dir string) (*Store, error) {
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, err
	}
	return &Store{root: root}, nil
}

// Put stores data under k unless an object is already there: the first
// writer wins and the existing bytes are left as they are. The object is
// written under a private temporary name and renamed into place, so no
// reader ever sees a partial bundle.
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
		return statErr
	}
	if err := s.root.MkdirAll(path.Dir(name), 0o700); err != nil {
		return err
	}
	return s.writeTemp(name, data)
}

// writeTemp writes data under a fresh temporary name next to name and renames
// it into place, cleaning up the temporary on every failure path.
func (s *Store) writeTemp(name string, data []byte) error {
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
			return err
		}
		if _, err := file.Write(data); err != nil {
			_ = file.Close()
			_ = s.root.Remove(tmp)
			return err
		}
		if err := file.Close(); err != nil {
			_ = s.root.Remove(tmp)
			return err
		}
		if err := s.root.Rename(tmp, name); err != nil {
			_ = s.root.Remove(tmp)
			return err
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
		return nil, err
	}
	defer func() { _ = file.Close() }()
	data, err := io.ReadAll(io.LimitReader(file, blob.MaxBundleBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > blob.MaxBundleBytes {
		return nil, blob.ErrTooLarge
	}
	return data, nil
}

// Ping reports that the root is still open.
func (s *Store) Ping(context.Context) error {
	_, err := s.root.Stat(".")
	return err
}
