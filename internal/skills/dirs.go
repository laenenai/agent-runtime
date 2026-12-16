package skills

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// SkillDir is one skill folder found on disk: a direct child of a configured
// directory that contains a SKILL.md.
type SkillDir struct {
	Name string
	Path string
}

// ParseDirList splits SKILLS_DIR or --skills-from, a comma-separated list of
// directories whose children are skill folders. Surrounding spaces and empty
// entries are dropped; a single directory is a list of one.
func ParseDirList(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		if part = strings.TrimSpace(part); part != "" {
			out = append(out, part)
		}
	}
	return out
}

// FindSkillDirs lists the skill folders of every directory, sorted by name.
// A folder without SKILL.md is not a skill and is skipped, as LoadCatalog
// skips it. One skill name in two directories is an error naming both paths:
// the catalog addresses a skill by name, so silently preferring one copy
// would hide which instructions the agent actually gets.
func FindSkillDirs(dirs []string) ([]SkillDir, error) {
	seen := make(map[string]string)
	var out []SkillDir
	for _, dir := range dirs {
		entries, err := os.ReadDir(dir)
		if err != nil {
			return nil, fmt.Errorf("skills: read skills directory %s: %w", dir, err)
		}
		for _, entry := range entries {
			if !entry.IsDir() {
				continue
			}
			path := filepath.Join(dir, entry.Name())
			if _, err := os.Stat(filepath.Join(path, "SKILL.md")); errors.Is(err, fs.ErrNotExist) {
				continue
			} else if err != nil {
				return nil, fmt.Errorf("skills: stat %s/SKILL.md: %w", path, err)
			}
			if other, duplicate := seen[entry.Name()]; duplicate {
				return nil, fmt.Errorf("skills: skill %q is in two directories: %s and %s", entry.Name(), other, path)
			}
			seen[entry.Name()] = path
			out = append(out, SkillDir{Name: entry.Name(), Path: path})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// LoadCatalogDirs loads one catalog from several skill directories. A single
// directory loads exactly as LoadCatalog(os.DirFS(dir)) always has; several
// are merged, and a skill name found in two of them fails the load.
func LoadCatalogDirs(dirs []string) (*Catalog, error) {
	if len(dirs) == 1 {
		return LoadCatalog(os.DirFS(dirs[0]))
	}
	located, err := FindSkillDirs(dirs)
	if err != nil {
		return nil, err
	}
	set := make(bundleSet, len(located))
	for _, dir := range located {
		set[dir.Name] = os.DirFS(dir.Path)
	}
	return LoadCatalog(set)
}
