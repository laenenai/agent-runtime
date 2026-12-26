// Command skillbundle packages one skill folder as a gzip-compressed canonical
// tar and prints the canonical hash a run token must carry. scripts/
// skill-bundle.sh is its operator-facing wrapper.
package main

import (
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

func main() {
	if err := run(os.Args[1:]); err != nil {
		slog.Error("skillbundle: exit", "error", err)
		os.Exit(1)
	}
}

func run(args []string) error {
	fs := flag.NewFlagSet("skillbundle", flag.ContinueOnError)
	output := fs.String("o", "", "output bundle path (default <skill>.tar.gz in the current directory)")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("skillbundle: usage: skillbundle [-o bundle.tar.gz] <skill-dir>")
	}
	dir := fs.Arg(0)
	info, err := os.Stat(dir)
	if err != nil || !info.IsDir() {
		return fmt.Errorf("skillbundle: %s is not a directory", dir)
	}
	absolute, err := filepath.Abs(dir)
	if err != nil {
		return fmt.Errorf("skillbundle: resolve %s: %w", dir, err)
	}

	fsys := os.DirFS(dir)
	hashed, err := skillhash.FromDir(fsys)
	if err != nil {
		return fmt.Errorf("skillbundle: hash %s: %w", dir, err)
	}

	path := *output
	if path == "" {
		path = filepath.Base(absolute) + ".tar.gz"
	}
	file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600) //nolint:gosec // the operator named the output path on the command line.
	if err != nil {
		return fmt.Errorf("skillbundle: create bundle: %w", err)
	}
	writeErr := skills.WriteBundle(file, fsys)
	closeErr := file.Close()
	if writeErr != nil {
		return fmt.Errorf("skillbundle: write bundle: %w", writeErr)
	}
	if closeErr != nil {
		return fmt.Errorf("skillbundle: close bundle: %w", closeErr)
	}
	if _, err := os.Stdout.WriteString(hashed.Hash + "\n"); err != nil {
		return fmt.Errorf("skillbundle: print hash: %w", err)
	}
	return nil
}
