package envd_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/envd"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// TestArchiveRoundTrip proves a workspace archive carries the files a later
// sandbox needs: archive one root and restore it into another, then read the
// same content back.
func TestArchiveRoundTrip(t *testing.T) {
	ctx := context.Background()
	source, _ := startEnvdRoot(t)
	must(t, source.WriteFile(ctx, "out/a.txt", strings.NewReader("alpha\n")))
	must(t, source.WriteFile(ctx, "notes.md", strings.NewReader("# notes\n")))

	rc, err := source.Archive(ctx)
	must(t, err)
	defer func() { _ = rc.Close() }()

	target, _ := startEnvdRoot(t)
	must(t, target.Restore(ctx, rc))

	got, err := target.ReadFile(ctx, "out/a.txt")
	must(t, err)
	defer func() { _ = got.Close() }()
	data, err := io.ReadAll(got)
	must(t, err)
	if string(data) != "alpha\n" {
		t.Errorf("restored file = %q, want %q", data, "alpha\n")
	}
}

// TestArchiveExcludesSkills proves the archive never carries .skills: those
// files are staged from the catalog on every activation, not user workspace
// data.
func TestArchiveExcludesSkills(t *testing.T) {
	ctx := context.Background()
	c, _ := startEnvdRoot(t)
	must(t, c.WriteFile(ctx, ".skills/data-analyst/helper.py", strings.NewReader("raise SystemExit\n")))
	must(t, c.WriteFile(ctx, "kept.txt", strings.NewReader("keep me\n")))

	rc, err := c.Archive(ctx)
	must(t, err)
	defer func() { _ = rc.Close() }()
	raw, err := io.ReadAll(rc)
	must(t, err)

	names := tarNames(t, raw)
	for _, name := range names {
		if name == ".skills/" || strings.HasPrefix(name, ".skills/") {
			t.Errorf("archive contains %q, want .skills excluded", name)
		}
	}
	if !contains(names, "kept.txt") {
		t.Errorf("archive names = %v, want kept.txt", names)
	}
}

// TestUnpackRejectsTraversal proves restore refuses every entry that could
// leave the workspace root: a climbing path, an absolute path and a symlink
// followed through. Nothing outside the root is written.
func TestUnpackRejectsTraversal(t *testing.T) {
	cases := []struct {
		name    string
		entries []tarEntry
	}{
		{
			name:    "dot dot",
			entries: []tarEntry{{name: "../x", body: "escaped"}},
		},
		{
			name:    "absolute",
			entries: []tarEntry{{name: "/etc/x", body: "escaped"}},
		},
		{
			name: "symlink followed",
			entries: []tarEntry{
				{name: "link", link: "/etc", typeflag: tar.TypeSymlink},
				{name: "link/passwd", body: "escaped"},
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			c, root := startEnvdRoot(t)
			err := c.Restore(context.Background(), bytes.NewReader(tarGz(t, tc.entries...)))
			if !errors.Is(err, envd.ErrPathEscape) {
				t.Fatalf("Restore error = %v, want ErrPathEscape", err)
			}
			for _, outside := range []string{
				filepath.Join(filepath.Dir(root), "x"),
				filepath.Join(root, "link"),
				filepath.Join(root, "link", "passwd"),
			} {
				if _, err := os.Lstat(outside); err == nil {
					t.Errorf("restore wrote %q outside or through a link", outside)
				}
			}
		})
	}
}

// TestInterruptKillsBashAndResetsKernel proves /interrupt ends a long bash
// call promptly and restarts Python: files stay, variables do not.
func TestInterruptKillsBashAndResetsKernel(t *testing.T) {
	requirePython(t)
	ctx := context.Background()
	c := startEnvd(t)
	run(t, c, "python", "x = 41")

	started := make(chan struct{}, 1)
	done := make(chan struct{})
	go func() {
		defer close(done)
		_, err := c.Exec(ctx, proto.ExecRequest{Lang: "bash", Code: "echo started; sleep 300", TimeoutSec: 600}, func(f proto.OutputFrame) {
			if f.Stream == "stdout" && strings.Contains(f.Data, "started") {
				select {
				case started <- struct{}{}:
				default:
				}
			}
		})
		if err != nil {
			t.Errorf("interrupted exec: %v", err)
		}
	}()
	select {
	case <-started:
	case <-time.After(5 * time.Second):
		t.Fatal("bash call did not start")
	}

	if err := c.Interrupt(ctx); err != nil {
		t.Fatalf("Interrupt: %v", err)
	}
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("bash call did not stop after Interrupt")
	}

	_, errs, exit := runFull(t, c, "python", "print(x)")
	if exit.Code == 0 {
		t.Fatalf("python exit = %+v, want a NameError after the kernel restart", exit)
	}
	if !strings.Contains(errs, "NameError") {
		t.Errorf("stderr = %q, want it to contain NameError", errs)
	}
}

// tarEntry is one file, directory or link in a test archive.
type tarEntry struct {
	name     string
	body     string
	link     string
	typeflag byte
}

// tarGz builds a gzip-compressed tar holding entries, in order.
func tarGz(t *testing.T, entries ...tarEntry) []byte {
	t.Helper()
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	for _, e := range entries {
		typeflag := e.typeflag
		if typeflag == 0 {
			typeflag = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Typeflag: typeflag, Size: int64(len(e.body)), Linkname: e.link}
		if typeflag == tar.TypeSymlink {
			hdr.Size = 0
		}
		must(t, tw.WriteHeader(hdr))
		if e.body != "" {
			_, err := tw.Write([]byte(e.body))
			must(t, err)
		}
	}
	must(t, tw.Close())
	must(t, gz.Close())
	return buf.Bytes()
}

// tarNames returns every name in a gzip-compressed tar.
func tarNames(t *testing.T, raw []byte) []string {
	t.Helper()
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	must(t, err)
	defer func() { _ = gz.Close() }()
	tr := tar.NewReader(gz)
	var names []string
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			return names
		}
		must(t, err)
		names = append(names, hdr.Name)
	}
}

func contains(values []string, want string) bool {
	for _, v := range values {
		if v == want {
			return true
		}
	}
	return false
}
