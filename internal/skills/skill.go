// Package skills parses agentskills.io SKILL.md documents and serves a
// catalog of them.
//
// A skill body is untrusted content: instructions an LLM may follow, plus
// resources it may ask to read. The catalog therefore exposes only files
// below the skill's own directory. ReadFile validates the requested path
// before joining it, so neither "..", an absolute path nor a symlink can
// reach a neighbouring skill or the host filesystem.
//
// Invariant: every Skill in a Catalog was accepted by Parse, so its Name
// equals its directory name; no caller-supplied value decides which
// directory is read.
package skills

import (
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

// Skill is one parsed SKILL.md. Body is the Markdown after the frontmatter,
// with surrounding whitespace removed.
type Skill struct {
	Name          string
	Description   string
	License       string
	Compatibility string
	AllowedTools  []string
	Metadata      map[string]string
	Body          string
}

// Limits from the agentskills.io frontmatter specification.
const (
	maxNameLen          = 64
	maxDescriptionLen   = 1024
	maxCompatibilityLen = 500
)

// namePattern admits lowercase letters and digits separated by single
// hyphens, which also rules out a leading, trailing or consecutive hyphen.
var namePattern = regexp.MustCompile(`^[a-z0-9]+(?:-[a-z0-9]+)*$`)

// frontmatter is the YAML document between the two leading "---" lines.
type frontmatter struct {
	Name          string         `yaml:"name"`
	Description   string         `yaml:"description"`
	License       string         `yaml:"license"`
	Compatibility string         `yaml:"compatibility"`
	AllowedTools  string         `yaml:"allowed-tools"`
	Metadata      map[string]any `yaml:"metadata"`
}

// Parse validates one SKILL.md and returns the skill it declares. dirName is
// the skill's directory name, which the frontmatter name must equal: the
// catalog addresses a skill by its directory, so a mismatch would let a
// document claim an identity that does not locate its files.
func Parse(dirName string, skillMD []byte) (Skill, error) {
	header, body, ok := splitFrontmatter(strings.ReplaceAll(string(skillMD), "\r\n", "\n"))
	if !ok {
		return Skill{}, fmt.Errorf("skills: %s: missing YAML frontmatter", dirName)
	}

	var fm frontmatter
	if err := yaml.Unmarshal([]byte(header), &fm); err != nil {
		return Skill{}, fmt.Errorf("skills: %s: parse frontmatter: %w", dirName, err)
	}

	if !namePattern.MatchString(fm.Name) || utf8.RuneCountInString(fm.Name) > maxNameLen {
		return Skill{}, fmt.Errorf("skills: %s: invalid name %q", dirName, fm.Name)
	}
	if fm.Name != dirName {
		return Skill{}, fmt.Errorf("skills: %s: name %q does not match directory", dirName, fm.Name)
	}

	description := strings.TrimSpace(fm.Description)
	if description == "" || utf8.RuneCountInString(description) > maxDescriptionLen {
		return Skill{}, fmt.Errorf("skills: %s: description must be 1-%d characters", dirName, maxDescriptionLen)
	}

	compatibility := strings.TrimSpace(fm.Compatibility)
	if utf8.RuneCountInString(compatibility) > maxCompatibilityLen {
		return Skill{}, fmt.Errorf("skills: %s: compatibility exceeds %d characters", dirName, maxCompatibilityLen)
	}

	metadata := make(map[string]string, len(fm.Metadata))
	for key, value := range fm.Metadata {
		s, ok := value.(string)
		if !ok {
			return Skill{}, fmt.Errorf("skills: %s: metadata %q is not a string", dirName, key)
		}
		metadata[key] = s
	}
	if len(metadata) == 0 {
		metadata = nil
	}

	return Skill{
		Name:          fm.Name,
		Description:   description,
		License:       strings.TrimSpace(fm.License),
		Compatibility: compatibility,
		AllowedTools:  strings.Fields(fm.AllowedTools),
		Metadata:      metadata,
		Body:          strings.TrimSpace(body),
	}, nil
}

// splitFrontmatter splits a document at the first line that is exactly "---"
// after a leading "---" line. It reports false when either delimiter is
// missing.
func splitFrontmatter(doc string) (header, body string, ok bool) {
	lines := strings.Split(doc, "\n")
	if len(lines) < 3 || lines[0] != "---" {
		return "", "", false
	}
	for i := 1; i < len(lines); i++ {
		if lines[i] == "---" {
			return strings.Join(lines[1:i], "\n"), strings.Join(lines[i+1:], "\n"), true
		}
	}
	return "", "", false
}
