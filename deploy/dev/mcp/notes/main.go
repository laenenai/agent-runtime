// Command notes-mcp is the dev stack's stand-in for "your systems": a small
// MCP server with four note tools that keeps its state in memory.
//
// It exists so the runtime's MCP path can be exercised end to end without a
// real CRM or ticketing system. The annotations are the point: list and get
// are read-only, create is a write with no annotation (so it needs approval),
// and delete is destructive. A real server behind agentgateway behaves the
// same way; the runtime treats anything it cannot prove is read-only as a
// write.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"strconv"
	"sync"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

// note is one stored note.
type note struct {
	ID    string `json:"id"`
	Title string `json:"title"`
	Body  string `json:"body"`
}

// store is the server's in-memory state. The dev stack is not durable and does
// not need to be: a restart is a clean notebook.
type store struct {
	mu    sync.Mutex
	notes []note
	next  int
}

func (s *store) list() []note {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]note, len(s.notes))
	copy(out, s.notes)
	return out
}

func (s *store) get(id string) (note, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, n := range s.notes {
		if n.ID == id {
			return n, true
		}
	}
	return note{}, false
}

func (s *store) create(title, body string) note {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.next++
	n := note{ID: strconv.Itoa(s.next), Title: title, Body: body}
	s.notes = append(s.notes, n)
	return n
}

func (s *store) delete(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, n := range s.notes {
		if n.ID == id {
			s.notes = append(s.notes[:i], s.notes[i+1:]...)
			return true
		}
	}
	return false
}

// The tool inputs. Their JSON tags become the MCP input schema the model sees;
// a field without omitempty is required.
type (
	noArgs  struct{}
	getArgs struct {
		ID string `json:"id" jsonschema:"the note id from notes.list"`
	}
	createArgs struct {
		Title string `json:"title" jsonschema:"short title"`
		Body  string `json:"body" jsonschema:"note body"`
	}
	deleteArgs struct {
		ID string `json:"id" jsonschema:"the note id from notes.list"`
	}
)

// notesTargetArgKey is the tool _meta key the runtime reads to build a
// destructive action's confirmation phrase (see internal/tools/mcp.go). It is
// the full name of the proto option laenenai.tools.v1.target_arg.
const notesTargetArgKey = "laenenai.tools.v1.target_arg"

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stderr, nil))
	slog.SetDefault(logger)

	s := &store{}
	server := mcp.NewServer(&mcp.Implementation{
		Name:    "notes-mcp",
		Version: "0.1.0",
	}, nil)

	mcp.AddTool(server, &mcp.Tool{
		Name:        "notes.list",
		Description: "List every note. Returns a JSON array of {id, title, body}.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(context.Context, *mcp.CallToolRequest, noArgs) (*mcp.CallToolResult, any, error) {
		return jsonResult(s.list())
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "notes.get",
		Description: "Read one note by id.",
		Annotations: &mcp.ToolAnnotations{ReadOnlyHint: true},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in getArgs) (*mcp.CallToolResult, any, error) {
		n, ok := s.get(in.ID)
		if !ok {
			return nil, nil, fmt.Errorf("no note with id %q", in.ID)
		}
		return jsonResult(n)
	})

	// No annotation: the safe default is that this changes something.
	mcp.AddTool(server, &mcp.Tool{
		Name:        "notes.create",
		Description: "Create a note with a title and a body and return it.",
	}, func(_ context.Context, _ *mcp.CallToolRequest, in createArgs) (*mcp.CallToolResult, any, error) {
		if in.Title == "" {
			return nil, nil, errors.New("title is required")
		}
		return jsonResult(s.create(in.Title, in.Body))
	})

	mcp.AddTool(server, &mcp.Tool{
		Name:        "notes.delete",
		Description: "Delete a note by id. This cannot be undone.",
		Annotations: &mcp.ToolAnnotations{DestructiveHint: boolPtr(true)},
		Meta:        mcp.Meta{notesTargetArgKey: "id"},
	}, func(_ context.Context, _ *mcp.CallToolRequest, in deleteArgs) (*mcp.CallToolResult, any, error) {
		if !s.delete(in.ID) {
			return nil, nil, fmt.Errorf("no note with id %q", in.ID)
		}
		return jsonResult(map[string]string{"deleted": in.ID})
	})

	mux := http.NewServeMux()
	mux.Handle("/mcp", mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server {
		return server
	}, nil))
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	addr := os.Getenv("MCP_ADDR")
	if addr == "" {
		addr = ":13001"
	}
	srv := &http.Server{
		Addr:              addr,
		Handler:           mux,
		ReadHeaderTimeout: 10 * time.Second,
	}
	slog.Info("notes-mcp: listening", "addr", addr, "path", "/mcp")
	if err := srv.ListenAndServe(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		slog.Error("notes-mcp: serve", "error", err)
		os.Exit(1)
	}
}

// jsonResult renders a value as the one text part of an MCP result. The
// runtime joins text parts, so JSON is what the model reads.
func jsonResult(v any) (*mcp.CallToolResult, any, error) {
	data, err := json.Marshal(v)
	if err != nil {
		return nil, nil, fmt.Errorf("encode result: %w", err)
	}
	return &mcp.CallToolResult{Content: []mcp.Content{&mcp.TextContent{Text: string(data)}}}, nil, nil
}

func boolPtr(b bool) *bool { return &b }
