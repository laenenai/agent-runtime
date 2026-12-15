package skills

import (
	"archive/tar"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"path"
	"time"
)

// ErrUnsupportedFile reports a bundle that contains something other than a
// regular file or a directory: a link, a device or a FIFO. A skill bundle has
// no legitimate use for any of them, and following or recreating one is how an
// archive escapes the directory it is extracted into.
var ErrUnsupportedFile = errors.New("skills: bundle contains an unsupported file type")

// CanonicalHash returns "sha256:<hex>", the SHA-256 of a canonical tar of
// fsys. The tar is deterministic so that the same skill content hashes the
// same wherever and whenever it is packaged:
//
//   - entries are visited in lexical path order;
//   - a file's mode is 0755 when any execute bit is set and 0644 otherwise; a
//     directory's is 0755;
//   - every mtime is zero, and uid, gid, owner and group names are empty.
//
// It is the content address the app approves and the run token carries. A
// bundle whose computed hash differs from that value is refused before any of
// its files are served.
func CanonicalHash(fsys fs.FS) (string, error) {
	sum := sha256.New()
	if err := writeCanonicalTar(sum, fsys); err != nil {
		return "", err
	}
	return "sha256:" + hex.EncodeToString(sum.Sum(nil)), nil
}

// WriteBundle writes fsys as a gzip-compressed canonical tar, the form a skill
// source downloads. The hash is over the uncompressed tar, so it does not
// depend on the compressor.
func WriteBundle(w io.Writer, fsys fs.FS) error {
	gz := gzip.NewWriter(w)
	if err := writeCanonicalTar(gz, fsys); err != nil {
		_ = gz.Close()
		return err
	}
	return gz.Close()
}

// writeCanonicalTar is CanonicalHash's and WriteBundle's one encoding.
func writeCanonicalTar(w io.Writer, fsys fs.FS) error {
	tw := tar.NewWriter(w)
	err := fs.WalkDir(fsys, ".", func(name string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if name == "." {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return fmt.Errorf("skills: stat %s: %w", name, err)
		}
		header := &tar.Header{
			Name:    name,
			ModTime: time.Unix(0, 0).UTC(),
			Format:  tar.FormatPAX,
		}
		switch {
		case entry.IsDir():
			header.Name = name + "/"
			header.Typeflag = tar.TypeDir
			header.Mode = 0o755
		case info.Mode().IsRegular():
			header.Typeflag = tar.TypeReg
			header.Mode = 0o644
			if info.Mode().Perm()&0o111 != 0 {
				header.Mode = 0o755
			}
			header.Size = info.Size()
		default:
			return fmt.Errorf("%w: %s", ErrUnsupportedFile, name)
		}
		if err := tw.WriteHeader(header); err != nil {
			return fmt.Errorf("skills: write %s: %w", name, err)
		}
		if header.Typeflag != tar.TypeReg {
			return nil
		}
		file, err := fsys.Open(name)
		if err != nil {
			return fmt.Errorf("skills: open %s: %w", name, err)
		}
		_, copyErr := io.Copy(tw, file)
		closeErr := file.Close()
		if copyErr != nil {
			return fmt.Errorf("skills: copy %s: %w", name, copyErr)
		}
		if closeErr != nil {
			return fmt.Errorf("skills: close %s: %w", name, closeErr)
		}
		return nil
	})
	if err != nil {
		return err
	}
	if err := tw.Close(); err != nil {
		return fmt.Errorf("skills: close canonical tar: %w", err)
	}
	return nil
}

// cleanBundlePath validates one tar entry name. It returns the cleaned,
// slash-separated path and false for an absolute name, a name that climbs out
// of the root with "..", or a name that is not a valid fs.FS path.
func cleanBundlePath(name string) (string, bool) {
	if name == "" {
		return "", false
	}
	clean := path.Clean(name)
	if path.IsAbs(name) || !fs.ValidPath(clean) || clean == "." {
		return "", false
	}
	return clean, true
}
