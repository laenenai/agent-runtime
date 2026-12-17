// Package skillhash implements skill hash v1, the content address of a skill
// bundle in the app-runtime-v1 contract (README §4). The reference
// implementation is docs/contracts/app-runtime-v1/reference/skillhash.py.
package skillhash

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"io/fs"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// The bounds of README §4.1. They are counted the way the reference counts
// them, not as an archive library would.
const (
	maxCompressedBytes  = 20 * 1024 * 1024
	maxStreamBytes      = 108 * 1024 * 1024
	maxFileBytesTotal   = 100 * 1024 * 1024
	maxEntries          = 2000
	maxExtHeaderBytes   = 64 * 1024
	maxPathBytes        = 255
	maxSegments         = 16
	versionLine         = "skillhash v1\n"
	skillManifestName   = "SKILL.md"
	manifestFieldFormat = "%s %d %s %s\n"
)

// Result is a checked skill bundle. Manifest is the bytes hashed for Hash;
// Files holds the regular files, sorted byte-wise by path.
type Result struct {
	Hash     string
	Manifest []byte
	Files    []File
}

// File is one regular file in a checked bundle. Mode is normalised to 0755
// when any execute bit was set and 0644 otherwise.
type File struct {
	Path string
	Mode fs.FileMode
	Data []byte
}

// Refusal reports a bundle the contract refuses. Code is one of the stable
// reason codes from the reference implementation; the message carries the
// code only, never a path or content.
type Refusal struct {
	Code string
}

func (r Refusal) Error() string { return "skillhash: " + r.Code }

func refuse(code string) error { return &Refusal{Code: code} }

// entry is one file or directory before the whole-bundle rules are applied.
type entry struct {
	path  string
	isDir bool
	mode  fs.FileMode
	data  []byte
}

// FromDir checks a skill directory and returns its manifest and hash. It
// applies the same path, set and size rules as FromBundle.
func FromDir(fsys fs.FS) (Result, error) {
	var (
		entries []entry
		total   int64
	)
	err := fs.WalkDir(fsys, ".", func(name string, d fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		if name == "." {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return fmt.Errorf("skillhash: stat %s: %w", name, err)
		}
		isDir := d.IsDir()
		switch {
		case isDir:
		case info.Mode().IsRegular():
		default:
			return refuse("bad_entry_type")
		}
		if len(entries) == maxEntries {
			return refuse("too_many_entries")
		}
		checked, err := entryPath([]byte(name), isDir)
		if err != nil {
			return err
		}
		var data []byte
		if !isDir {
			if info.Size() > maxFileBytesTotal-total {
				return refuse("files_too_large")
			}
			data, err = fs.ReadFile(fsys, name)
			if err != nil {
				return fmt.Errorf("skillhash: read %s: %w", name, err)
			}
			if int64(len(data)) > maxFileBytesTotal-total {
				return refuse("files_too_large")
			}
			total += int64(len(data))
		}
		entries = append(entries, entry{
			path:  checked,
			isDir: isDir,
			mode:  normalMode(info.Mode()),
			data:  data,
		})
		return nil
	})
	if err != nil {
		return Result{}, err
	}
	return build(entries)
}

func normalMode(mode fs.FileMode) fs.FileMode {
	if mode&0o111 != 0 {
		return 0o755
	}
	return 0o644
}

// entryPath turns a raw member name into a checked path. An empty path with a
// nil error is the root directory entry, "." or "./", which is skipped.
func entryPath(raw []byte, isDir bool) (string, error) {
	if !utf8.Valid(raw) {
		return "", refuse("invalid_utf8")
	}
	name := string(raw)
	if isDir && (name == "." || name == "./") {
		return "", nil
	}
	name = strings.TrimPrefix(name, "./")
	if strings.HasSuffix(name, "/") {
		if !isDir {
			return "", refuse("trailing_slash")
		}
		name = name[:len(name)-1]
	}
	if err := checkPath(name); err != nil {
		return "", err
	}
	return name, nil
}

// checkPath applies README §4.3 to a name after the leading "./" and the
// directory's trailing "/" have been removed.
func checkPath(path string) error {
	switch {
	case path == "":
		return refuse("empty_path")
	case strings.HasPrefix(path, "/"):
		return refuse("absolute_path")
	case strings.Contains(path, "\\"):
		return refuse("backslash")
	}
	for _, r := range path {
		switch categoryOf(r) {
		case categoryCc, categoryCf:
			return refuse("control_or_format_char")
		case categoryCn:
			return refuse("unassigned_code_point")
		}
	}
	segments := strings.Split(path, "/")
	for _, segment := range segments {
		if segment == "" || segment == "." || segment == ".." {
			return refuse("bad_segment")
		}
	}
	if len(segments) > maxSegments {
		return refuse("too_many_segments")
	}
	if len(path) > maxPathBytes {
		return refuse("path_too_long")
	}
	if !isNFC(path) {
		return refuse("not_nfc")
	}
	return nil
}

// build applies the whole-bundle rules of README §4.4 and writes the manifest
// of §4.5.
func build(entries []entry) (Result, error) {
	seen := make(map[string]bool, len(entries))
	for _, e := range entries {
		if seen[e.path] {
			return Result{}, refuse("duplicate_entry")
		}
		seen[e.path] = true
	}

	nodes := make(map[string]string, len(entries))
	for _, e := range entries {
		kind := "file"
		if e.isDir {
			kind = "dir"
		}
		if existing, ok := nodes[e.path]; ok && existing != kind {
			return Result{}, refuse("file_dir_conflict")
		}
		nodes[e.path] = kind
		parts := strings.Split(e.path, "/")
		for i := 1; i < len(parts); i++ {
			prefix := strings.Join(parts[:i], "/")
			if existing, ok := nodes[prefix]; ok && existing != "dir" {
				return Result{}, refuse("file_dir_conflict")
			}
			nodes[prefix] = "dir"
		}
	}

	paths := make([]string, 0, len(nodes))
	for path := range nodes {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	folded := make(map[string]string, len(paths))
	for _, path := range paths {
		key := foldKey(path)
		if _, ok := folded[key]; ok {
			return Result{}, refuse("case_collision")
		}
		folded[key] = path
	}

	if nodes[skillManifestName] != "file" {
		return Result{}, refuse("no_skill_md")
	}

	files := make([]entry, 0, len(entries))
	for _, e := range entries {
		if !e.isDir {
			files = append(files, e)
		}
	}
	sort.Slice(files, func(i, j int) bool { return files[i].path < files[j].path })

	var manifest bytes.Buffer
	manifest.WriteString(versionLine)
	resultFiles := make([]File, 0, len(files))
	for _, f := range files {
		sum := sha256.Sum256(f.data)
		mode := "644"
		if f.mode&0o111 != 0 {
			mode = "755"
		}
		fmt.Fprintf(&manifest, manifestFieldFormat, mode, len(f.data), hex.EncodeToString(sum[:]), f.path)
		resultFiles = append(resultFiles, File{Path: f.path, Mode: f.mode, Data: f.data})
	}

	bytesManifest := manifest.Bytes()
	sum := sha256.Sum256(bytesManifest)
	return Result{
		Hash:     "sha256:" + hex.EncodeToString(sum[:]),
		Manifest: bytesManifest,
		Files:    resultFiles,
	}, nil
}

// FromBundle reads at most 20,971,520 compressed bytes from r and checks the
// gzip stream and tar inside it.
func FromBundle(r io.Reader) (Result, error) {
	blob, err := io.ReadAll(io.LimitReader(r, maxCompressedBytes+1))
	if err != nil {
		return Result{}, fmt.Errorf("skillhash: read bundle: %w", err)
	}
	if len(blob) > maxCompressedBytes {
		return Result{}, refuse("compressed_too_large")
	}
	stream, err := gunzip(blob)
	if err != nil {
		return Result{}, err
	}
	entries, err := readTar(stream)
	if err != nil {
		return Result{}, err
	}
	return build(entries)
}

// gunzip decodes exactly one gzip member. Go's gzip.Reader reads several
// members by default, so Multistream is turned off and the underlying
// bytes.Reader is checked for bytes after the member.
func gunzip(blob []byte) ([]byte, error) {
	reader := bytes.NewReader(blob)
	zr, err := gzip.NewReader(reader)
	if err != nil {
		return nil, refuse("bad_gzip")
	}
	zr.Multistream(false)
	out, err := io.ReadAll(io.LimitReader(zr, maxStreamBytes+1))
	if err != nil {
		return nil, refuse("bad_gzip")
	}
	if len(out) > maxStreamBytes {
		return nil, refuse("stream_too_large")
	}
	if err := zr.Close(); err != nil {
		return nil, refuse("bad_gzip")
	}
	if reader.Len() != 0 {
		return nil, refuse("gzip_trailing_data")
	}
	return out, nil
}

// readTar parses ustar, PAX and GNU headers itself. archive/tar repairs
// archives and does not apply these bounds, and every repair is a place where
// implementations disagree.
func readTar(tar []byte) ([]entry, error) {
	var (
		entries     []entry
		pax         map[string][]byte
		paxSet      bool
		longname    []byte
		hasLongname bool
		rootSeen    bool
		fileTotal   int64
		pos         int
	)
	for pos != len(tar) {
		if pos+512 > len(tar) {
			return nil, refuse("bad_header")
		}
		header := tar[pos : pos+512]
		pos += 512
		if allZero(header) {
			break
		}

		want, err := octal(header[148:156])
		if err != nil {
			return nil, err
		}
		if want != checksum(header, false) && want != checksum(header, true) {
			return nil, refuse("bad_header")
		}

		var name []byte
		switch string(header[257:265]) {
		case "ustar\x0000":
			name = cstring(header[0:100])
			if prefix := cstring(header[345:500]); len(prefix) > 0 {
				name = append(append(append([]byte(nil), prefix...), '/'), name...)
			}
		case "ustar  \x00":
			name = cstring(header[0:100])
		default:
			return nil, refuse("bad_header")
		}

		typ := header[156]
		size, err := octal(header[124:136])
		if err != nil {
			return nil, err
		}

		if typ == 'x' || typ == 'g' || typ == 'L' {
			if size > maxExtHeaderBytes {
				return nil, refuse("header_too_large")
			}
			if size < 0 || size > int64(len(tar)-pos) {
				return nil, refuse("bad_header")
			}
			data := tar[pos : pos+int(size)]
			pos += padded(int(size))
			switch typ {
			case 'x':
				if paxSet {
					return nil, refuse("bad_header")
				}
				var paxErr error
				pax, paxErr = readPAX(data)
				if paxErr != nil {
					return nil, paxErr
				}
				paxSet = true
			case 'L':
				if hasLongname {
					return nil, refuse("bad_header")
				}
				longname = bytes.TrimRight(data, "\x00")
				hasLongname = true
			default:
				// A PAX global 'g' record is ignored entirely.
			}
			continue
		}

		if typ != '0' && typ != 0 && typ != '5' {
			return nil, refuse("bad_entry_type")
		}
		isDir := typ == '5'

		if paxSet {
			if _, ok := pax["path"]; ok && hasLongname {
				return nil, refuse("bad_header")
			}
			if path, ok := pax["path"]; ok {
				name = path
			} else if hasLongname {
				name = longname
			}
		} else if hasLongname {
			name = longname
		}
		if paxSet {
			if rawSize, ok := pax["size"]; ok {
				size, err = paxSize(rawSize)
				if err != nil {
					return nil, err
				}
			}
		}
		mode, err := octal(header[100:108])
		if err != nil {
			return nil, err
		}
		pax, paxSet, longname, hasLongname = nil, false, nil, false

		if isDir && size != 0 {
			return nil, refuse("bad_header")
		}
		if !isDir {
			if size > maxFileBytesTotal-fileTotal {
				return nil, refuse("files_too_large")
			}
			fileTotal += size
		}
		if size < 0 || size > int64(len(tar)-pos) {
			return nil, refuse("bad_header")
		}
		data := tar[pos : pos+int(size)]
		pos += padded(int(size))

		path, err := entryPath(name, isDir)
		if err != nil {
			return nil, err
		}
		if path == "" {
			if rootSeen {
				return nil, refuse("duplicate_entry")
			}
			rootSeen = true
			continue
		}
		if len(entries) == maxEntries {
			return nil, refuse("too_many_entries")
		}
		fileMode := fs.FileMode(0o644)
		if mode&0o111 != 0 {
			fileMode = 0o755
		}
		e := entry{path: path, isDir: isDir, mode: fileMode}
		if !isDir {
			e.data = append([]byte(nil), data...)
		}
		entries = append(entries, e)
	}
	if paxSet || hasLongname {
		return nil, refuse("bad_header")
	}
	return entries, nil
}

func allZero(block []byte) bool {
	for _, b := range block {
		if b != 0 {
			return false
		}
	}
	return true
}

func cstring(field []byte) []byte {
	if i := bytes.IndexByte(field, 0); i >= 0 {
		return field[:i]
	}
	return field
}

func padded(size int) int { return (size + 511) &^ 511 }

// octal reads a tar numeric field: NUL-terminated, space-trimmed, octal, and
// never base-256. An empty field is zero.
func octal(field []byte) (int64, error) {
	if len(field) > 0 && field[0]&0x80 != 0 {
		return 0, refuse("bad_header")
	}
	field = cstring(field)
	field = bytes.Trim(field, " ")
	if len(field) == 0 {
		return 0, nil
	}
	for _, c := range field {
		if c < '0' || c > '7' {
			return 0, refuse("bad_header")
		}
	}
	value, err := strconv.ParseInt(string(field), 8, 64)
	if err != nil {
		return 0, refuse("bad_header")
	}
	return value, nil
}

func checksum(header []byte, signed bool) int64 {
	var sum int64
	for i, b := range header {
		if i >= 148 && i < 156 {
			b = ' '
		}
		if signed && b > 127 {
			sum += int64(b) - 256
		} else {
			sum += int64(b)
		}
	}
	return sum
}

// readPAX parses one PAX extended header. Only path and size are kept; every
// other key is ignored. A GNU sparse key is a refused entry type.
func readPAX(data []byte) (map[string][]byte, error) {
	records := make(map[string][]byte)
	for i := 0; i < len(data); {
		space := bytes.IndexByte(data[i:], ' ')
		if space < 0 {
			return nil, refuse("bad_header")
		}
		space += i
		if space == i {
			return nil, refuse("bad_header")
		}
		for _, c := range data[i:space] {
			if c < '0' || c > '9' {
				return nil, refuse("bad_header")
			}
		}
		length, err := strconv.Atoi(string(data[i:space]))
		if err != nil || length <= 0 {
			return nil, refuse("bad_header")
		}
		if length <= space-i+1 || i+length > len(data) {
			return nil, refuse("bad_header")
		}
		record := data[space+1 : i+length]
		if len(record) == 0 || record[len(record)-1] != '\n' {
			return nil, refuse("bad_header")
		}
		key, value, found := bytes.Cut(record[:len(record)-1], []byte("="))
		if !found {
			return nil, refuse("bad_header")
		}
		if bytes.HasPrefix(key, []byte("GNU.sparse.")) {
			return nil, refuse("bad_entry_type")
		}
		if string(key) == "path" || string(key) == "size" {
			if _, exists := records[string(key)]; exists {
				return nil, refuse("bad_header")
			}
			if len(value) == 0 {
				return nil, refuse("bad_header")
			}
			records[string(key)] = value
		}
		i += length
	}
	return records, nil
}

func paxSize(raw []byte) (int64, error) {
	if len(raw) == 0 {
		return 0, refuse("bad_header")
	}
	for _, c := range raw {
		if c < '0' || c > '9' {
			return 0, refuse("bad_header")
		}
	}
	value, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return 0, refuse("bad_header")
	}
	return value, nil
}
