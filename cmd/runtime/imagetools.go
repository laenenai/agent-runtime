package main

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path"
	"strings"

	"github.com/laenenai/agent-runtime/internal/natsx"
)

// maxImageToolsBytes caps one image's tools.md. The description goes into
// every run's system prompt, so a file over the cap is a startup error rather
// than a silently truncated prompt.
const maxImageToolsBytes = 4 << 10

// loadImageTools reads <dir>/<image>/tools.md for every allowed image: the
// operator's description of the tools that image provides. An empty dir turns
// the feature off. A missing file is a warning and leaves that image without a
// description. The contents are trusted operator config and are never logged.
func loadImageTools(dir string, images []string) (map[string]string, error) {
	out := make(map[string]string)
	if dir == "" {
		return out, nil
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return nil, fmt.Errorf("runtime: SANDBOX_TOOLS_DIR: %w", err)
	}
	defer func() { _ = root.Close() }()

	for _, image := range images {
		if !natsx.ValidID(image) {
			return nil, fmt.Errorf("runtime: SANDBOX_TOOLS_DIR: image %q: %w", image, natsx.ErrInvalidID)
		}
		name := path.Join(image, "tools.md")
		desc, err := readImageTools(root, name)
		if errors.Is(err, fs.ErrNotExist) {
			slog.Warn("runtime: sandbox image has no tools description", "image", image, "file", name)
			continue
		}
		if err != nil {
			return nil, fmt.Errorf("runtime: SANDBOX_TOOLS_DIR: %s: %w", name, err)
		}
		if desc != "" {
			out[image] = desc
		}
	}
	return out, nil
}

// readImageTools reads one description, refusing one over maxImageToolsBytes.
func readImageTools(root *os.Root, name string) (string, error) {
	f, err := root.Open(name)
	if err != nil {
		return "", err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxImageToolsBytes+1))
	if err != nil {
		return "", err
	}
	if len(data) > maxImageToolsBytes {
		return "", fmt.Errorf("larger than %d bytes", maxImageToolsBytes)
	}
	return strings.TrimSpace(string(data)), nil
}
