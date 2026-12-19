package skills

import (
	"context"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strings"
	"time"

	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/tenancy"
)

// Resolve fetches every skill the run token allows, for the run's tenant tk,
// and returns one catalog built from the verified bundles. The token is the whole list: a skill absent
// from it is not in the catalog, and a duplicate name is refused because two
// versions of one identity cannot both be approved.
//
// Every bundle must contain SKILL.md at its root. A source that returns an
// empty directory has not delivered the skill the token named, and the run
// stops rather than starting without it.
func Resolve(ctx context.Context, src Source, tk tenancy.Key, refs []authn.SkillRef) (*Catalog, error) {
	ctx = withResolveScope(ctx)
	set := make(bundleSet, len(refs))
	for _, ref := range refs {
		if _, duplicate := set[ref.Name]; duplicate {
			return nil, fmt.Errorf("%w: duplicate skill %q", ErrInvalidRef, ref.Name)
		}
		fsys, err := src.Fetch(ctx, tk, ref)
		if err != nil {
			return nil, fmt.Errorf("skills: fetch %q: %w", ref.Name, err)
		}
		if _, err := fs.Stat(fsys, "SKILL.md"); err != nil {
			return nil, fmt.Errorf("skills: %q: bundle has no SKILL.md: %w", ref.Name, err)
		}
		set[ref.Name] = fsys
	}

	catalog, err := LoadCatalog(set)
	if err != nil {
		return nil, fmt.Errorf("skills: load approved bundles: %w", err)
	}
	for _, ref := range refs {
		if _, ok := catalog.Get(ref.Name); !ok {
			return nil, fmt.Errorf("skills: %q: bundle declares a different skill", ref.Name)
		}
	}
	return catalog, nil
}

// bundleSet presents several skill-root filesystems as one directory of skill
// directories, which is the shape LoadCatalog and Catalog expect. A path's
// first component selects the bundle; the rest is opened inside it, so a
// bundle can never reach a sibling.
type bundleSet map[string]fs.FS

// Open implements fs.FS.
func (b bundleSet) Open(name string) (fs.File, error) {
	if name == "." {
		names := make([]string, 0, len(b))
		for name := range b {
			names = append(names, name)
		}
		sort.Strings(names)
		entries := make([]fs.DirEntry, 0, len(names))
		for _, name := range names {
			entries = append(entries, fs.FileInfoToDirEntry(bundleDirInfo(name)))
		}
		return &bundleRoot{entries: entries}, nil
	}
	if !fs.ValidPath(name) {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrInvalid}
	}
	first, rest := name, "."
	if i := strings.IndexByte(name, '/'); i >= 0 {
		first, rest = name[:i], name[i+1:]
	}
	sub, ok := b[first]
	if !ok {
		return nil, &fs.PathError{Op: "open", Path: name, Err: fs.ErrNotExist}
	}
	return sub.Open(rest)
}

// bundleRoot is the synthetic root directory of a bundleSet.
type bundleRoot struct {
	entries []fs.DirEntry
	offset  int
}

func (r *bundleRoot) Stat() (fs.FileInfo, error) { return bundleDirInfo("."), nil }
func (r *bundleRoot) Read([]byte) (int, error)   { return 0, fs.ErrInvalid }
func (r *bundleRoot) Close() error               { return nil }

func (r *bundleRoot) ReadDir(n int) ([]fs.DirEntry, error) {
	rest := r.entries[r.offset:]
	if n <= 0 {
		r.offset = len(r.entries)
		return rest, nil
	}
	if len(rest) == 0 {
		return nil, io.EOF
	}
	if n > len(rest) {
		n = len(rest)
	}
	r.offset += n
	return rest[:n], nil
}

// bundleDirInfo is one skill directory at the synthetic root. Its content is
// the selected bundle; its mode and timestamp are not meaningful.
type bundleDirInfo string

func (d bundleDirInfo) Name() string       { return string(d) }
func (d bundleDirInfo) Size() int64        { return 0 }
func (d bundleDirInfo) Mode() fs.FileMode  { return fs.ModeDir | 0o755 }
func (d bundleDirInfo) ModTime() time.Time { return time.Time{} }
func (d bundleDirInfo) IsDir() bool        { return true }
func (d bundleDirInfo) Sys() any           { return nil }
