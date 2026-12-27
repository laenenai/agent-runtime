package apphosttest

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"testing"
)

// Bundle packs dir as a gzipped tar archive with "./"-prefixed member names,
// the shape `tar -C dir .` writes: a "./" root directory entry, then "./name"
// for every entry below it, in sorted order for reproducible archives. The
// directory fixtures are the contract's skill hash fixtures in
// docs/contracts/app-runtime-v1/fixtures; the archive bytes themselves are not
// hashed (skill hash v1 covers the manifest), only their content is.
func Bundle(t *testing.T, fixtureDir string) []byte {
	t.Helper()

	var names []string
	if err := fs.WalkDir(os.DirFS(fixtureDir), ".", func(name string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		names = append(names, name)
		return nil
	}); err != nil {
		t.Fatalf("apphosttest: walk fixture: %v", err)
	}
	sort.Strings(names)

	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	writeEntry := func(name string, mode fs.FileMode, size int64, isDir bool, data []byte) {
		t.Helper()
		header := &tar.Header{Typeflag: tar.TypeReg, Name: name, Mode: int64(mode.Perm()), Size: size}
		if isDir {
			header.Typeflag = tar.TypeDir
		}
		if err := tw.WriteHeader(header); err != nil {
			t.Fatalf("apphosttest: write tar header: %v", err)
		}
		if len(data) > 0 {
			if _, err := tw.Write(data); err != nil {
				t.Fatalf("apphosttest: write tar entry: %v", err)
			}
		}
	}

	for _, name := range names {
		if name == "." {
			writeEntry("./", 0o755, 0, true, nil)
			continue
		}
		info, err := os.Stat(filepath.Join(fixtureDir, name))
		if err != nil {
			t.Fatalf("apphosttest: stat fixture entry: %v", err)
		}
		if info.IsDir() {
			writeEntry("./"+name+"/", info.Mode(), 0, true, nil)
			continue
		}
		// #nosec G304 -- name comes from walking fixtureDir, the committed
		// fixture directory the calling test names, not request input.
		data, err := os.ReadFile(filepath.Join(fixtureDir, name))
		if err != nil {
			t.Fatalf("apphosttest: read fixture entry: %v", err)
		}
		writeEntry("./"+name, info.Mode(), int64(len(data)), false, data)
	}

	if err := tw.Close(); err != nil {
		t.Fatalf("apphosttest: close tar: %v", err)
	}
	if err := zw.Close(); err != nil {
		t.Fatalf("apphosttest: close gzip: %v", err)
	}
	return buf.Bytes()
}
