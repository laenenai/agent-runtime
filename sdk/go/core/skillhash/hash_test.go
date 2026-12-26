package skillhash

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const fixturesDir = "../../../../docs/contracts/app-runtime-v1/fixtures"

type expectedFixtures struct {
	SkillHash string `json:"skillhash"`
	Unicode   string `json:"unicode"`
	Fixtures  []struct {
		Path      string `json:"path"`
		Generated bool   `json:"generated"`
		Expect    struct {
			Hash    string `json:"hash"`
			Refused string `json:"refused"`
		} `json:"expect"`
	} `json:"fixtures"`
}

// TestFixtures reproduces every hash and every refusal in the contract's
// expected.json. Directory fixtures go through FromDir and archives through
// FromBundle; the three committed manifests must match byte for byte.
func TestFixtures(t *testing.T) {
	t.Parallel()

	raw, err := os.ReadFile(filepath.Join(fixturesDir, "expected.json"))
	if err != nil {
		t.Fatal(err)
	}
	var expected expectedFixtures
	if err := json.Unmarshal(raw, &expected); err != nil {
		t.Fatal(err)
	}
	if expected.SkillHash != "v1" {
		t.Errorf("skillhash = %q, want v1", expected.SkillHash)
	}
	if expected.Unicode != "16.0.0" {
		t.Errorf("unicode = %q, want 16.0.0", expected.Unicode)
	}
	if len(expected.Fixtures) != 50 {
		t.Fatalf("expected.json has %d fixtures, want 50", len(expected.Fixtures))
	}

	manifests := map[string]string{
		"01-minimal/": "01-minimal.manifest.txt",
		"02-scripts/": "02-scripts.manifest.txt",
		"03-nested/":  "03-nested.manifest.txt",
	}

	for _, fixture := range expected.Fixtures {
		fixture := fixture
		t.Run(fixture.Path, func(t *testing.T) {
			t.Parallel()

			var (
				result Result
				err    error
			)
			switch {
			case fixture.Generated:
				result, err = FromBundle(bytes.NewReader(generatedTooLargeBundle(t)))
			case strings.HasSuffix(fixture.Path, "/"):
				name := strings.TrimSuffix(fixture.Path, "/")
				result, err = FromDir(os.DirFS(filepath.Join(fixturesDir, name)))
			default:
				file, openErr := os.Open(filepath.Join(fixturesDir, fixture.Path))
				if openErr != nil {
					t.Fatal(openErr)
				}
				defer func() { _ = file.Close() }()
				result, err = FromBundle(file)
			}

			if fixture.Expect.Refused != "" {
				if err == nil {
					t.Fatalf("accepted fixture, want refusal %q", fixture.Expect.Refused)
				}
				var refusal *Refusal
				if !errors.As(err, &refusal) {
					t.Fatalf("error = %v, want *Refusal", err)
				}
				if refusal.Code != fixture.Expect.Refused {
					t.Fatalf("refusal = %q, want %q", refusal.Code, fixture.Expect.Refused)
				}
				return
			}
			if err != nil {
				t.Fatalf("FromDir/FromBundle: %v", err)
			}
			if result.Hash != fixture.Expect.Hash {
				t.Errorf("hash = %q, want %q", result.Hash, fixture.Expect.Hash)
			}
			if name, ok := manifests[fixture.Path]; ok {
				want, readErr := os.ReadFile(filepath.Join(fixturesDir, name))
				if readErr != nil {
					t.Fatal(readErr)
				}
				if !bytes.Equal(result.Manifest, want) {
					t.Errorf("manifest =\n%s\nwant\n%s", result.Manifest, want)
				}
			}
		})
	}
}

// generatedTooLargeBundle builds the one fixture the repository does not
// commit: a gzip stream over 20 MiB that decompresses well below 108 MiB.
func generatedTooLargeBundle(t *testing.T) []byte {
	t.Helper()

	var tarBuf bytes.Buffer
	tw := tar.NewWriter(&tarBuf)
	document := []byte("---\nname: demo\ndescription: Demonstrate.\n---\nDo it.\n")
	if err := tw.WriteHeader(&tar.Header{Name: "SKILL.md", Mode: 0o644, Size: int64(len(document)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(document); err != nil {
		t.Fatal(err)
	}
	blob := make([]byte, 21<<20)
	if _, err := rand.Read(blob); err != nil {
		t.Fatal(err)
	}
	if err := tw.WriteHeader(&tar.Header{Name: "random.bin", Mode: 0o644, Size: int64(len(blob)), Typeflag: tar.TypeReg}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(blob); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}

	var gzBuf bytes.Buffer
	zw, err := gzip.NewWriterLevel(&gzBuf, gzip.BestCompression)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := zw.Write(tarBuf.Bytes()); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if gzBuf.Len() <= maxCompressedBytes {
		t.Fatalf("generated fixture is %d bytes, want more than %d", gzBuf.Len(), maxCompressedBytes)
	}
	return gzBuf.Bytes()
}

// TestUnicodeTables proves the pinned tables are Unicode 16.0.0: U+1F80 has
// only a full folding to U+1F00 U+03B9, so simple folding leaves it alone, and
// U+1CEC0, assigned in 17.0.0, is still unassigned here.
func TestUnicodeTables(t *testing.T) {
	t.Parallel()

	if got := foldKey("\u1F80"); got != "\u1F80" {
		t.Errorf("foldKey(U+1F80) = %q, want itself", got)
	}
	if got := foldKey("\u1F88"); got != "\u1F80" {
		t.Errorf("foldKey(U+1F88) = %q, want U+1F80", got)
	}
	if got := categoryOf(0x1CEC0); got != categoryCn {
		t.Errorf("categoryOf(U+1CEC0) = %v, want Cn", got)
	}
}
