package skills

import (
	"archive/tar"
	"compress/gzip"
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

// WriteBundle writes fsys as a gzip-compressed tar, the form a skill source
// downloads. The bundle's identity is the skill hash v1 manifest
// (sdk/go/core/skillhash), which hashes file names and contents rather than the
// tar encoding.
func WriteBundle(w io.Writer, fsys fs.FS) error {
	gz := gzip.NewWriter(w)
	tw := tar.NewWriter(gz)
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
		_ = gz.Close()
		return err
	}
	if err := tw.Close(); err != nil {
		_ = gz.Close()
		return fmt.Errorf("skills: close tar: %w", err)
	}
	if err := gz.Close(); err != nil {
		return fmt.Errorf("skills: close gzip: %w", err)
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
