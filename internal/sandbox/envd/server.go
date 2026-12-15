// Package envd is the in-VM agent: a tiny HTTP server, reachable only over
// vsock (or a unix socket in development), that runs code and moves files for
// the sandbox node.
//
// The security invariant is that every file operation is confined to the
// workspace root. All access goes through os.Root, which refuses absolute
// paths, "..", and symlinks that resolve outside the root — so a path handed
// to envd by a model cannot read or write the rest of the VM. Requests that try
// are answered with 400, which the client reports as ErrPathEscape.
//
// A second invariant: a bash call is a process group, and the whole group is
// killed when the call times out or the client goes away. No background child
// outlives its call, and no background child can hold the output pipes open
// past the deadline. The persistent python kernel follows the same rule when a
// cell times out: its whole process group dies before the error is reported.
package envd

import (
	"encoding/json"
	"errors"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// ErrPathEscape is returned by the client when the server refuses a path, and
// reported by the server as 400. The error never carries the path.
var ErrPathEscape = errors.New("envd: path escapes the workspace root")

// Config configures a Server. Root is the only directory it can touch. Python
// is the interpreter used for "python" execs; empty means "python3".
type Config struct {
	Root   string
	Python string
}

// Server serves the envd HTTP API. Create one with New and serve it on a
// listener: a vsock listener in production, a unix socket in tests and local
// development.
type Server struct {
	cfg    Config
	python *pythonKernel
}

// New returns a Server rooted at cfg.Root.
func New(cfg Config) *Server {
	if cfg.Python == "" {
		cfg.Python = "python3"
	}
	return &Server{cfg: cfg, python: newPythonKernel(cfg.Root, cfg.Python)}
}

// Close stops the persistent python kernel, if one was started. The kernel
// outlives individual exec calls by design, so the process that owns the
// server decides when it ends; in a sandbox that is when the VM goes away.
func (s *Server) Close() error {
	s.python.mu.Lock()
	defer s.python.mu.Unlock()
	s.python.stop()
	return nil
}

// Serve serves HTTP on l until l is closed. It returns nil when the listener
// is closed, so a caller shutting down does not have to treat that as a fault.
func (s *Server) Serve(l net.Listener) error {
	srv := &http.Server{
		Handler:           s,
		ReadHeaderTimeout: 10 * time.Second,
	}
	// There is no ServeTLS: the transport is a vsock/unix socket, so TLS is
	// neither available nor needed.
	err := srv.Serve(l) // #nosec G114 -- timeouts are set above.
	if errors.Is(err, http.ErrServerClosed) || errors.Is(err, net.ErrClosed) {
		return nil
	}
	return err
}

// ServeHTTP routes the envd API. It is a plain handler rather than a ServeMux
// because ServeMux rewrites paths with "." or ".." segments and repeated
// slashes instead of letting envd reject them as escapes.
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch {
	case r.URL.Path == "/exec":
		if r.Method != http.MethodPost {
			methodNotAllowed(w)
			return
		}
		s.handleExec(w, r)
	case strings.HasPrefix(r.URL.Path, "/files/"):
		name := strings.TrimPrefix(r.URL.Path, "/files/")
		switch r.Method {
		case http.MethodPut:
			s.handleWriteFile(w, r, name)
		case http.MethodGet:
			s.handleReadFile(w, name)
		default:
			methodNotAllowed(w)
		}
	case strings.HasPrefix(r.URL.Path, "/list/"):
		if r.Method != http.MethodGet {
			methodNotAllowed(w)
			return
		}
		s.handleList(w, strings.TrimPrefix(r.URL.Path, "/list/"))
	default:
		http.NotFound(w, r)
	}
}

// handleExec streams NDJSON OutputFrames, the last of which carries Exit.
func (s *Server) handleExec(w http.ResponseWriter, r *http.Request) {
	var req proto.ExecRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "bad request", http.StatusBadRequest)
		return
	}
	if req.Lang != "bash" && req.Lang != "python" {
		http.Error(w, "unsupported language", http.StatusBadRequest)
		return
	}

	w.Header().Set("Content-Type", "application/x-ndjson")
	w.WriteHeader(http.StatusOK)
	flusher, _ := w.(http.Flusher)

	var mu sync.Mutex
	emit := func(f proto.OutputFrame) {
		mu.Lock()
		defer mu.Unlock()
		if err := json.NewEncoder(w).Encode(f); err != nil {
			return
		}
		if flusher != nil {
			flusher.Flush()
		}
	}

	var exit proto.ExitInfo
	var err error
	if req.Lang == "python" {
		exit, err = s.python.exec(r.Context(), req.Code, execTimeout(req.TimeoutSec), emit)
	} else {
		exit, err = runBash(r.Context(), s.cfg.Root, req.Code, execTimeout(req.TimeoutSec), emit)
	}
	if err != nil {
		// The client went away; there is nobody left to tell.
		if r.Context().Err() != nil {
			return
		}
		emit(proto.OutputFrame{Exit: &proto.ExitInfo{Code: -1}})
		return
	}
	emit(proto.OutputFrame{Exit: &exit})
}

func (s *Server) handleWriteFile(w http.ResponseWriter, r *http.Request, reqPath string) {
	name, err := resolvePath(reqPath)
	if err != nil {
		http.Error(w, "path not allowed", http.StatusBadRequest)
		return
	}
	root, err := os.OpenRoot(s.cfg.Root)
	if err != nil {
		http.Error(w, "workspace unavailable", http.StatusInternalServerError)
		return
	}
	defer func() { _ = root.Close() }()

	if dir := path.Dir(name); dir != "." {
		if err := root.MkdirAll(dir, 0o755); err != nil {
			writePathError(w, err)
			return
		}
	}
	f, err := root.OpenFile(name, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o644)
	if err != nil {
		writePathError(w, err)
		return
	}
	defer func() { _ = f.Close() }()
	if _, err := io.Copy(f, r.Body); err != nil {
		http.Error(w, "write failed", http.StatusInternalServerError)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) handleReadFile(w http.ResponseWriter, reqPath string) {
	name, err := resolvePath(reqPath)
	if err != nil {
		http.Error(w, "path not allowed", http.StatusBadRequest)
		return
	}
	root, err := os.OpenRoot(s.cfg.Root)
	if err != nil {
		http.Error(w, "workspace unavailable", http.StatusInternalServerError)
		return
	}
	defer func() { _ = root.Close() }()

	f, err := root.Open(name)
	if err != nil {
		writePathError(w, err)
		return
	}
	defer func() { _ = f.Close() }()
	info, err := f.Stat()
	if err != nil {
		writePathError(w, err)
		return
	}
	if info.IsDir() {
		http.Error(w, "is a directory", http.StatusBadRequest)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	if _, err := io.Copy(w, f); err != nil {
		return
	}
}

func (s *Server) handleList(w http.ResponseWriter, reqPath string) {
	name, err := resolvePath(reqPath)
	if err != nil {
		http.Error(w, "path not allowed", http.StatusBadRequest)
		return
	}
	root, err := os.OpenRoot(s.cfg.Root)
	if err != nil {
		http.Error(w, "workspace unavailable", http.StatusInternalServerError)
		return
	}
	defer func() { _ = root.Close() }()

	infos := make([]proto.FileInfo, 0, 16)
	err = fs.WalkDir(root.FS(), name, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if p == name {
			return nil
		}
		info, err := d.Info()
		if err != nil {
			return err
		}
		infos = append(infos, proto.FileInfo{Path: p, Size: info.Size(), IsDir: d.IsDir()})
		return nil
	})
	if err != nil {
		writePathError(w, err)
		return
	}
	sort.Slice(infos, func(i, j int) bool { return infos[i].Path < infos[j].Path })

	w.Header().Set("Content-Type", "application/json")
	if err := json.NewEncoder(w).Encode(infos); err != nil {
		return
	}
}

// resolvePath maps a request path onto a path relative to the workspace root.
// A leading "/workspace/" is stripped so callers may use either the root or
// the VM's mount point. Everything else that is absolute, climbs out, or is not
// a clean relative slash path is an escape.
func resolvePath(p string) (string, error) {
	switch {
	case p == "/workspace", p == "/workspace/":
		p = ""
	case strings.HasPrefix(p, "/workspace/"):
		p = strings.TrimPrefix(p, "/workspace/")
	}
	if p == "" {
		return ".", nil
	}
	if strings.HasPrefix(p, "/") {
		return "", ErrPathEscape
	}
	clean := path.Clean(p)
	if clean == ".." || strings.HasPrefix(clean, "../") || !fs.ValidPath(clean) {
		return "", ErrPathEscape
	}
	return clean, nil
}

// writePathError maps an os.Root failure onto the wire. os.Root reports every
// refusal — "..", absolute paths, a symlink pointing out — with an unexported
// sentinel, so anything that is not plain "not found" is treated as a refused
// path.
func writePathError(w http.ResponseWriter, err error) {
	if errors.Is(err, fs.ErrNotExist) {
		http.Error(w, "not found", http.StatusNotFound)
		return
	}
	http.Error(w, "path not allowed", http.StatusBadRequest)
}

func methodNotAllowed(w http.ResponseWriter) {
	http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
}

func execTimeout(seconds int) time.Duration {
	if seconds <= 0 {
		return proto.DefaultExecTimeout
	}
	timeout := time.Duration(seconds) * time.Second
	if timeout > proto.MaxExecTimeout {
		return proto.MaxExecTimeout
	}
	return timeout
}
