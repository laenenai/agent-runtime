package gen_test

import (
	"bytes"
	"context"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

// TestGeneratedMatchesContract proves the committed sdk/go/gen tree is exactly
// what buf.gen.sdk-go.yaml produces from the contract protos.
func TestGeneratedMatchesContract(t *testing.T) {
	t.Parallel()

	root, err := filepath.Abs(filepath.Join("..", "..", ".."))
	if err != nil {
		t.Fatalf("resolve repository root: %v", err)
	}
	out := t.TempDir()
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, "buf", "generate",
		"docs/contracts/app-runtime-v1",
		"--template", "buf.gen.sdk-go.yaml",
		"-o", out,
	) // #nosec G204 -- fixed buf command; out is t.TempDir().
	cmd.Dir = root
	if output, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("buf generate: %v\n%s", err, output)
	}

	generated := filepath.Join(out, "sdk", "go", "gen")
	committed := filepath.Join(root, "sdk", "go", "gen")

	want := generatedFiles(t, generated)
	got := generatedFiles(t, committed)
	if len(want) == 0 {
		t.Fatal("buf generate produced no files")
	}

	for rel := range want {
		wantBytes, err := os.ReadFile(filepath.Join(generated, rel)) // #nosec G304 -- generated temp tree.
		if err != nil {
			t.Fatalf("read generated %s: %v", rel, err)
		}
		gotBytes, err := os.ReadFile(filepath.Join(committed, rel)) // #nosec G304 -- committed gen tree.
		if err != nil {
			t.Errorf("missing committed generated file %s: %v", rel, err)
			continue
		}
		if !bytes.Equal(gotBytes, wantBytes) {
			t.Errorf("committed %s differs from buf generate output; run buf generate with buf.gen.sdk-go.yaml", rel)
		}
	}
	for rel := range got {
		if _, ok := want[rel]; ok {
			continue
		}
		t.Errorf("committed gen file %s is not produced by buf generate", rel)
	}
}

func generatedFiles(t *testing.T, dir string) map[string]struct{} {
	t.Helper()
	files := make(map[string]struct{})
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || filepath.Ext(path) != ".go" || filepath.Base(path) == "contract_test.go" {
			return nil
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		files[rel] = struct{}{}
		return nil
	})
	if err != nil {
		t.Fatalf("walk %s: %v", dir, err)
	}
	return files
}
