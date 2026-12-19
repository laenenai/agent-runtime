package skills

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strings"
)

// ErrPathEscape is returned by ReadFile when a path is absolute, cleans to an
// invalid fs.FS path, or reaches a symlink. A caller may pass it back to the
// LLM as "path not allowed" without disclosing why.
var ErrPathEscape = errors.New("skills: path escapes skill directory")

// Summary is the progressive-disclosure view of a skill: the agent sees the
// name and description first, and activates the skill to read its body.
type Summary struct {
	Name        string
	Description string
}

// Catalog is an immutable set of skills loaded from an fs.FS. It is safe for
// concurrent use.
type Catalog struct {
	fsys   fs.FS
	skills map[string]Skill
}

// LoadCatalog parses every top-level directory of fsys that contains a
// SKILL.md. Other files and directories are ignored; a directory whose
// SKILL.md fails validation fails the whole load rather than being skipped,
// because a broken skill silently missing from the catalog is harder to
// diagnose than a failed start.
func LoadCatalog(fsys fs.FS) (*Catalog, error) {
	entries, err := fs.ReadDir(fsys, ".")
	if err != nil {
		return nil, fmt.Errorf("skills: read catalog: %w", err)
	}

	c := &Catalog{fsys: fsys, skills: make(map[string]Skill)}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		dirName := entry.Name()
		skillMD, err := fs.ReadFile(fsys, dirName+"/SKILL.md")
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("skills: read %s/SKILL.md: %w", dirName, err)
		}
		skill, err := Parse(dirName, skillMD)
		if err != nil {
			return nil, fmt.Errorf("skills: load %s: %w", dirName, err)
		}
		c.skills[skill.Name] = skill
	}
	return c, nil
}

// List returns every skill's name and description, sorted by name.
func (c *Catalog) List() []Summary {
	out := make([]Summary, 0, len(c.skills))
	for _, skill := range c.skills {
		out = append(out, Summary{Name: skill.Name, Description: skill.Description})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// Restrict returns a catalog containing only the named skills, sharing the
// same underlying filesystem. A name the catalog does not hold is omitted: the
// run token and the configured source are intersected, never merged, so a token
// cannot make a skill appear and a source cannot add one the token omits.
//
// A nil catalog restricts to nil. Restricting to no names returns an empty,
// non-nil catalog, which lists no skills and activates none.
func (c *Catalog) Restrict(names []string) *Catalog {
	if c == nil {
		return nil
	}
	out := &Catalog{fsys: c.fsys, skills: make(map[string]Skill, len(names))}
	for _, name := range names {
		if skill, ok := c.skills[name]; ok {
			out.skills[name] = skill
		}
	}
	return out
}

// Get returns the named skill. An absent skill is not an error: the agent may
// have invented the name.
func (c *Catalog) Get(name string) (Skill, bool) {
	skill, ok := c.skills[name]
	return skill, ok
}

// Files lists the paths below the named skill's directory, relative to it and
// excluding its SKILL.md. Directories and symlinks are omitted, so the list
// names only regular resources the skill can read.
func (c *Catalog) Files(name string) ([]string, error) {
	skill, ok := c.skills[name]
	if !ok {
		return nil, fmt.Errorf("skills: %s: %w", name, fs.ErrNotExist)
	}

	prefix := skill.Name + "/"
	var files []string
	err := fs.WalkDir(c.fsys, skill.Name, func(p string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() || entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if rel := strings.TrimPrefix(p, prefix); rel != "SKILL.md" {
			files = append(files, rel)
		}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("skills: list %s: %w", name, err)
	}
	return files, nil
}

// ReadFile reads one resource of the named skill. rel is relative to the
// skill's directory.
//
// The path is validated before it is joined: an absolute path, a path that
// does not satisfy fs.ValidPath after path.Clean, and a path that traverses a
// symlink all return ErrPathEscape. A missing file returns an error wrapping
// fs.ErrNotExist.
func (c *Catalog) ReadFile(name, rel string) ([]byte, error) {
	skill, ok := c.skills[name]
	if !ok {
		return nil, fmt.Errorf("skills: %s: %w", name, fs.ErrNotExist)
	}

	clean := path.Clean(rel)
	if path.IsAbs(rel) || !fs.ValidPath(clean) {
		return nil, fmt.Errorf("skills: %s: %q: %w", name, rel, ErrPathEscape)
	}

	linked, err := traversesSymlink(c.fsys, path.Join(skill.Name, clean))
	if err != nil {
		return nil, fmt.Errorf("skills: %s: %q: %w", name, rel, err)
	}
	if linked {
		return nil, fmt.Errorf("skills: %s: %q: %w", name, rel, ErrPathEscape)
	}

	data, err := fs.ReadFile(c.fsys, path.Join(skill.Name, clean))
	if err != nil {
		return nil, fmt.Errorf("skills: read %s/%s: %w", skill.Name, clean, err)
	}
	return data, nil
}

// traversesSymlink reports whether any component of rel is a symlink, using
// directory entries rather than fs.Stat, which would follow the link. A
// missing component is not a symlink: ReadFile reports it as fs.ErrNotExist.
func traversesSymlink(fsys fs.FS, rel string) (bool, error) {
	parts := strings.Split(rel, "/")
	dir := "."
	for i, part := range parts {
		entries, err := fs.ReadDir(fsys, dir)
		if err != nil {
			return false, err
		}
		found := false
		for _, entry := range entries {
			if entry.Name() != part {
				continue
			}
			if entry.Type()&fs.ModeSymlink != 0 {
				return true, nil
			}
			found = true
			break
		}
		if !found {
			return false, nil
		}
		if i < len(parts)-1 {
			dir = path.Join(dir, part)
		}
	}
	return false, nil
}

// Digest identifies the named skill's files: a SHA-256 over every regular
// file under its directory, by sorted path, with each path and content
// length-prefixed. The same files give the same digest whatever their source,
// so a run can tell whether a reload produced exactly the catalogue it loaded
// before. A skill outside the catalog is an error.
func (c *Catalog) Digest(name string) (string, error) {
	if c == nil {
		return "", fmt.Errorf("skills: %q is not in the catalog", name)
	}
	if _, ok := c.skills[name]; !ok {
		return "", fmt.Errorf("skills: %q is not in the catalog", name)
	}
	sub, err := fs.Sub(c.fsys, name)
	if err != nil {
		return "", fmt.Errorf("skills: digest %q: %w", name, err)
	}
	var files []string
	if err := fs.WalkDir(sub, ".", func(p string, d fs.DirEntry, werr error) error {
		if werr != nil {
			return werr
		}
		if d.Type().IsRegular() {
			files = append(files, p)
		}
		return nil
	}); err != nil {
		return "", fmt.Errorf("skills: digest %q: %w", name, err)
	}
	sort.Strings(files)
	h := sha256.New()
	for _, p := range files {
		data, err := fs.ReadFile(sub, p)
		if err != nil {
			return "", fmt.Errorf("skills: digest %q: %w", name, err)
		}
		_, _ = fmt.Fprintf(h, "%d:%s:%d:", len(p), p, len(data))
		_, _ = h.Write(data)
	}
	return "sha256:" + hex.EncodeToString(h.Sum(nil)), nil
}
