// Command gatewayctl renders the kill-switch deny list into agentgateway's
// config, so an MCP tool stopped through the controls bucket is refused by the
// gateway even when called directly, without the runtime.
//
// It watches the NATS KV bucket "controls" with controls.Watcher, maps the
// stopped tools to the names agentgateway authorizes on, renders the template
// it is given, and replaces the output atomically (a temporary file in the
// same directory, then a rename). The gateway watches that file and reloads
// it; a single-file bind mount would keep the old inode, which is why the
// directory is mounted instead.
//
// Naming. controls stores the runtime's tool name. The runtime prefixes every
// MCP tool with "mcp_", and a gateway multiplexing several targets exposes it
// as "<target>_<tool>", so a toolsd tool is "mcp_tools_fx_convert" to the
// runtime. agentgateway authorizes the server-side name, "fx_convert", so
// gatewayctl strips both prefixes. A name that is not an MCP tool (a sandbox,
// web or built-in tool) never reaches the gateway and is skipped.
//
// Failure. The output is written from the first complete snapshot onwards.
// While NATS is unreachable after that, the last rendered config stays in
// place and /healthz answers 503; agentgateway keeps enforcing it. Before the
// first write, the checked-in empty-deny baseline is what the gateway starts
// from, and the runtime itself refuses to start runs until its own snapshot
// has loaded.
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"text/template"
	"time"

	"github.com/nats-io/nats.go"
	"github.com/nats-io/nats.go/jetstream"
	"gopkg.in/yaml.v3"

	"github.com/laenenai/agent-runtime/internal/controls"
	"github.com/laenenai/agent-runtime/internal/natsx"
)

const (
	// renderInterval is how often the deny list is compared with the last
	// render. controls.Watcher fans out puts only, so a removed switch (a
	// resume) is noticed by re-reading the snapshot rather than by an event.
	// It stays far inside the ten-second budget the design gives the gateway.
	renderInterval = 250 * time.Millisecond
	// watcherRetryInterval is how long gatewayctl waits before opening the
	// controls bucket again. The bucket is created by the runtime at start-up,
	// which in the dev stack happens after the compose services are up.
	watcherRetryInterval = time.Second
	// shutdownTimeout bounds a clean stop of the health server.
	shutdownTimeout = 5 * time.Second
)

// runtimeMCPPrefix is the prefix the runtime gives every MCP tool name.
const runtimeMCPPrefix = "mcp_"

func main() {
	if err := run(); err != nil {
		slog.Error("gatewayctl: exit", "error", err)
		os.Exit(1)
	}
}

func run() (err error) {
	var (
		natsURL      = flag.String("nats-url", nats.DefaultURL, "NATS server URL")
		natsCA       = flag.String("nats-ca", os.Getenv("NATS_CA"), "path to the CA certificate for NATS TLS")
		natsUser     = flag.String("nats-user", os.Getenv("KEYS_NATS_USER"), "KEYS account NATS username")
		natsPassword = flag.String("nats-password", os.Getenv("KEYS_NATS_PASSWORD"), "KEYS account NATS password")
		natsCreds    = flag.String("nats-creds", os.Getenv("KEYS_NATS_CREDS"), "path to a KEYS account NATS credentials file (production)")
		tmplPath     = flag.String("template", "deploy/dev/agentgateway/config.tmpl.yaml", "agentgateway config template to render")
		outPath      = flag.String("out", "deploy/dev/agentgateway/config.yaml", "path of the rendered agentgateway config")
		listen       = flag.String("listen", ":9082", "address of the /healthz server")
		baselineOnly = flag.Bool("baseline", false, "write the empty-deny-list render to -out if it does not exist, then exit")
	)
	flag.Parse()

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	tmpl, err := parseTemplate(*tmplPath)
	if err != nil {
		return err
	}
	targets, err := gatewayTargets(tmpl)
	if err != nil {
		return err
	}
	// The rendered config is not checked in. Until the first controls snapshot
	// loads, the gateway needs a file to start from: the empty-deny-list render.
	if err := ensureBaseline(tmpl, *outPath); err != nil {
		return err
	}
	if *baselineOnly {
		return nil
	}

	// The health server starts before NATS is reached, so /healthz can answer
	// 503 rather than refuse the connection while the controls bucket is
	// still unavailable.
	health := &controlHealth{}
	httpSrv := &http.Server{
		Addr:              *listen,
		Handler:           healthHandler(health),
		ReadHeaderTimeout: 10 * time.Second,
	}
	serveErr := make(chan error, 1)
	go func() { serveErr <- httpSrv.ListenAndServe() }()
	slog.Info("gatewayctl: listening", "addr", *listen, "template", *tmplPath, "out", *outPath)
	defer func() {
		shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
		defer cancel()
		if shutdownErr := httpSrv.Shutdown(shutdownCtx); shutdownErr != nil && err == nil {
			err = fmt.Errorf("gatewayctl: shutdown: %w", shutdownErr)
		}
	}()

	nc, err := natsx.ConnectKeys(natsx.Options{
		URL:           *natsURL,
		Name:          "gatewayctl-keys",
		CAFile:        *natsCA,
		User:          *natsUser,
		Password:      *natsPassword,
		CredsFile:     *natsCreds,
		RetryOnFailed: true,
	})
	if err != nil {
		return fmt.Errorf("gatewayctl: %w", err)
	}
	defer nc.Close()
	js, err := jetstream.New(nc)
	if err != nil {
		return fmt.Errorf("gatewayctl: jetstream: %w", err)
	}
	watcher, err := watchControls(ctx, js, serveErr)
	if err != nil {
		return err
	}
	health.set(watcher)

	return renderLoop(ctx, watcher, tmpl, targets, *outPath, serveErr)
}

// watchControls opens the controls bucket, retrying until it exists and NATS
// answers. The bucket is part of the runtime's own start-up, so a watcher that
// gave up here would leave the gateway on the empty baseline for good.
func watchControls(ctx context.Context, js jetstream.JetStream, serveErr <-chan error) (*controls.Watcher, error) {
	for {
		watcher, err := controls.NewWatcher(ctx, js)
		if err == nil {
			return watcher, nil
		}
		if ctx.Err() != nil {
			return nil, fmt.Errorf("gatewayctl: watch controls: %w", ctx.Err())
		}
		slog.Warn("gatewayctl: controls unavailable; retrying", "error", err)
		select {
		case <-ctx.Done():
			return nil, fmt.Errorf("gatewayctl: watch controls: %w", ctx.Err())
		case err := <-serveErr:
			return nil, fmt.Errorf("gatewayctl: health server: %w", err)
		case <-time.After(watcherRetryInterval):
		}
	}
}

// renderLoop waits for the first snapshot, renders the config, and renders it
// again whenever the deny list changes. A re-render that does not change the
// list is skipped, so the gateway is not reloaded for nothing.
func renderLoop(ctx context.Context, watcher *controls.Watcher, tmpl *template.Template, targets []string, out string, serveErr <-chan error) error {
	ticker := time.NewTicker(renderInterval)
	defer ticker.Stop()

	ready := watcher.Ready()
	var last []string
	wrote := false
	render := func() {
		denied := DeniedTools(watcher.Snapshot(), time.Now(), targets)
		if wrote && slices.Equal(denied, last) {
			return
		}
		data, err := RenderConfig(tmpl, denied)
		if err != nil {
			slog.Error("gatewayctl: render failed; keeping the last config", "error", err)
			return
		}
		if err := writeAtomic(out, data); err != nil {
			slog.Error("gatewayctl: write failed; keeping the last config", "error", err)
			return
		}
		last = denied
		wrote = true
		slog.Info("gatewayctl: config rendered", "denied_tools", len(denied))
	}

	for {
		select {
		case <-ctx.Done():
			return nil
		case err := <-serveErr:
			if errors.Is(err, http.ErrServerClosed) {
				return nil
			}
			return fmt.Errorf("gatewayctl: health server: %w", err)
		case <-ready:
			// Closed once; the ticker takes over from here.
			ready = nil
			render()
		case <-ticker.C:
			if ready == nil {
				render()
			}
		}
	}
}

// controlHealth tracks the watcher for /healthz. It is a separate type so the
// endpoint can answer while the watcher does not exist yet: before the
// controls bucket can be opened, nothing has loaded.
type controlHealth struct {
	mu      sync.RWMutex
	watcher *controls.Watcher
}

func (h *controlHealth) set(watcher *controls.Watcher) {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.watcher = watcher
}

// status reports whether the first snapshot has loaded and, if it has, how
// many seconds the watch has been disconnected.
func (h *controlHealth) status() (loaded bool, staleSeconds float64) {
	h.mu.RLock()
	defer h.mu.RUnlock()
	if h.watcher == nil {
		return false, 0
	}
	select {
	case <-h.watcher.Ready():
		return true, h.watcher.StaleSeconds()
	default:
		return false, 0
	}
}

// healthHandler answers /healthz: 503 until the first snapshot has loaded, and
// 503 while the watch is disconnected, so an operator or a probe sees that the
// rendered config may be stale.
func healthHandler(health *controlHealth) http.Handler {
	return http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		loaded, stale := health.status()
		if !loaded {
			http.Error(rw, "controls not loaded yet", http.StatusServiceUnavailable)
			return
		}
		if stale > 0 {
			http.Error(rw, "controls watch disconnected", http.StatusServiceUnavailable)
			return
		}
		rw.WriteHeader(http.StatusOK)
		_, _ = rw.Write([]byte("ok\n"))
	})
}

// DeniedTools maps the tools stopped globally or for any tenant to their
// agentgateway names. The result is sorted and free of duplicates, because the
// same tool can be stopped globally and for several tenants at once.
func DeniedTools(snapshot controls.Snapshot, now time.Time, targets []string) []string {
	seen := make(map[string]struct{})
	denied := make([]string, 0)
	for _, sw := range snapshot.All(now) {
		if sw.Kind != controls.KindTool {
			continue
		}
		name, ok := RuntimeNameToGatewayName(sw.Name, targets)
		if !ok {
			// A sandbox, web or built-in tool: it never passes through the
			// gateway, so there is nothing for the gateway to deny.
			continue
		}
		if _, duplicate := seen[name]; duplicate {
			continue
		}
		seen[name] = struct{}{}
		denied = append(denied, name)
	}
	sort.Strings(denied)
	return denied
}

// RuntimeNameToGatewayName reports the name agentgateway authorizes on for a
// runtime tool name, and false when the name is not an MCP tool.
//
// Two prefixes stand between the two names. The runtime prefixes every MCP
// tool it discovers with "mcp_", and a gateway that multiplexes several
// targets exposes a tool as "<target>_<tool>" (agentgateway's target name
// prefixes the server's tool name). mcpAuthorization still evaluates the
// server-side tool name, against the tool's own target, so both prefixes are
// stripped: the runtime's "mcp_tools_fx_convert" is agentgateway's
// "fx_convert". A single-target gateway does not prefix, and the target loop
// leaves the name unchanged there.
//
// The runtime's sanitization is also lossy (a server tool called "notes.list"
// becomes "mcp_notes_notes_create" at the runtime), so a server name containing
// a character outside [A-Za-z0-9_-] cannot be recovered here; such a tool stays
// stopped by the runtime and, once it exists, by the STS.
//
// When one target name is a prefix of another, the longest match wins, because
// it is the prefix agentgateway actually applied.
func RuntimeNameToGatewayName(runtimeName string, targets []string) (string, bool) {
	name, ok := strings.CutPrefix(runtimeName, runtimeMCPPrefix)
	if !ok || name == "" {
		return "", false
	}
	longest := ""
	for _, target := range targets {
		if target == "" || len(target) <= len(longest) {
			continue
		}
		if rest, found := strings.CutPrefix(name, target+"_"); found && rest != "" {
			longest = target
		}
	}
	if longest != "" {
		name = strings.TrimPrefix(name, longest+"_")
	}
	return name, true
}

// templateData is what the agentgateway template is rendered with. DeniedTools
// is the sorted list DeniedTools returns.
type templateData struct {
	DeniedTools []string
}

// parseTemplate parses the agentgateway config template and registers the
// celList function its deny-list rule uses, plus env so the template can enable
// the tracing block only when the dev stack exports telemetry.
func parseTemplate(path string) (*template.Template, error) {
	tmpl, err := template.New(filepath.Base(path)).
		Funcs(template.FuncMap{"celList": celList, "env": os.Getenv}).
		ParseFiles(path)
	if err != nil {
		return nil, fmt.Errorf("gatewayctl: parse template %s: %w", path, err)
	}
	return tmpl, nil
}

// gatewayTargets reads the target names from the template rendered with an
// empty deny list. They are what agentgateway prefixes an exposed tool name
// with when it multiplexes several targets, and the mapping strips them to
// recover the server-side name mcpAuthorization evaluates.
func gatewayTargets(tmpl *template.Template) ([]string, error) {
	rendered, err := RenderConfig(tmpl, nil)
	if err != nil {
		return nil, err
	}
	var cfg struct {
		MCP struct {
			Targets []struct {
				Name string `yaml:"name"`
			} `yaml:"targets"`
		} `yaml:"mcp"`
	}
	if err := yaml.Unmarshal(rendered, &cfg); err != nil {
		return nil, fmt.Errorf("gatewayctl: parse rendered config: %w", err)
	}
	targets := make([]string, 0, len(cfg.MCP.Targets))
	for _, target := range cfg.MCP.Targets {
		if target.Name != "" {
			targets = append(targets, target.Name)
		}
	}
	return targets, nil
}

// RenderConfig renders the template with the deny list.
func RenderConfig(tmpl *template.Template, denied []string) ([]byte, error) {
	var buf bytes.Buffer
	if err := tmpl.Execute(&buf, templateData{DeniedTools: denied}); err != nil {
		return nil, fmt.Errorf("gatewayctl: render config: %w", err)
	}
	return buf.Bytes(), nil
}

// ensureBaseline writes the template rendered with an empty deny list to out
// when out does not exist yet. An existing file is kept: it holds the last
// deny list, and replacing it with an empty one would reopen stopped tools
// until the controls snapshot loads.
func ensureBaseline(tmpl *template.Template, out string) error {
	if _, err := os.Stat(out); err == nil {
		return nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return fmt.Errorf("gatewayctl: stat %s: %w", out, err)
	}
	data, err := RenderConfig(tmpl, nil)
	if err != nil {
		return err
	}
	if err := writeAtomic(out, data); err != nil {
		return err
	}
	slog.Info("gatewayctl: baseline config written", "out", out)
	return nil
}

// celList renders names as a CEL string-list literal: ["a", "b"]. Every name
// is quoted, so a name can only ever be a list element and never a piece of
// CEL of its own.
func celList(names []string) string {
	var b strings.Builder
	b.WriteByte('[')
	for i, name := range names {
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(strconv.Quote(name))
	}
	b.WriteByte(']')
	return b.String()
}

// writeAtomic replaces path with data so that a concurrent reader sees either
// the old file or the new one, never a partial one: the bytes go to a
// temporary file in the same directory, are flushed, and are then renamed over
// path. The rename is atomic within one filesystem, which is why the temporary
// file must not be in the system temporary directory.
func writeAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("gatewayctl: create temp for %s: %w", path, err)
	}
	tmp := f.Name()
	defer func() {
		if tmp != "" {
			_ = os.Remove(tmp)
		}
	}()

	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		return fmt.Errorf("gatewayctl: write %s: %w", tmp, err)
	}
	if err := f.Chmod(0o644); err != nil {
		_ = f.Close()
		return fmt.Errorf("gatewayctl: chmod %s: %w", tmp, err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		return fmt.Errorf("gatewayctl: sync %s: %w", tmp, err)
	}
	if err := f.Close(); err != nil {
		return fmt.Errorf("gatewayctl: close %s: %w", tmp, err)
	}
	if err := os.Rename(tmp, path); err != nil {
		return fmt.Errorf("gatewayctl: rename %s: %w", tmp, err)
	}
	tmp = ""
	return nil
}
