package main

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// stubOpsServer answers the ops SwitchService endpoints the way the Connect
// protocol does over HTTP (unary POST, JSON codec) and records the last
// request. It is hand-rolled on purpose: artctl's side of the repository may
// not import the runtime's generated ops client (the artctl-sdk-only rule),
// so the test speaks the protocol itself.
type stubOpsServer struct {
	mu     sync.Mutex
	path   string
	body   map[string]any
	refuse bool
}

func (s *stubOpsServer) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.path = r.URL.Path
	raw, _ := io.ReadAll(r.Body)
	s.body = nil
	_ = json.Unmarshal(raw, &s.body)
	if s.refuse {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{
			"code":    "unauthenticated",
			"message": "the operator credential was refused",
		})
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = w.Write([]byte("{}"))
}

// field returns the last request's field.
func (s *stubOpsServer) field(name string) any {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.body == nil {
		return nil
	}
	return s.body[name]
}

// startOpsStub serves the stub and returns its base URL.
func startOpsStub(t *testing.T, stub *stubOpsServer) string {
	t.Helper()
	srv := httptest.NewServer(stub)
	t.Cleanup(srv.Close)
	return srv.URL
}

// runArtctl runs one artctl command line, capturing its output.
func runArtctl(t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out, errOut bytes.Buffer
	err := run(args, &out, &errOut)
	return out.String(), err
}

// TestControlStopCallsOpsEndpoint proves `artctl control stop` turns its
// positional kind and name, --reason and --for into one ops Stop request.
func TestControlStopCallsOpsEndpoint(t *testing.T) {
	stub := &stubOpsServer{}
	url := startOpsStub(t, stub)
	out, err := runArtctl(t, "control", "stop", "tool", "python",
		"--reason", "INC-2041 duplicate bookings", "--for", "2h", "--api", url)
	if err != nil {
		t.Fatalf("control stop: %v", err)
	}
	if want := "/laenenai.agentruntime.ops.v1.SwitchService/Stop"; stub.path != want {
		t.Errorf("dialled %q, want the ops Stop endpoint", stub.path)
	}
	if got := stub.field("kind"); got != "tool" {
		t.Errorf("kind = %v, want tool", got)
	}
	if got := stub.field("name"); got != "python" {
		t.Errorf("name = %v, want python", got)
	}
	if got := stub.field("reason"); got != "INC-2041 duplicate bookings" {
		t.Errorf("reason = %v, want the command's reason", got)
	}
	// protojson carries int64 as a string (the proto3 JSON mapping), so 7200
	// arrives as "7200".
	if got := stub.field("durationSec"); got != "7200" {
		t.Errorf("durationSec = %v (%T), want \"7200\"", got, got)
	}
	if !strings.Contains(out, "stopped tool python globally") {
		t.Errorf("output = %q, want the stop confirmation", out)
	}
}

// TestControlResumeCallsOpsEndpoint proves `artctl control resume` reaches the
// ops Resume endpoint with the named target.
func TestControlResumeCallsOpsEndpoint(t *testing.T) {
	stub := &stubOpsServer{}
	url := startOpsStub(t, stub)
	out, err := runArtctl(t, "control", "resume", "runs", "--api", url)
	if err != nil {
		t.Fatalf("control resume: %v", err)
	}
	if want := "/laenenai.agentruntime.ops.v1.SwitchService/Resume"; stub.path != want {
		t.Errorf("dialled %q, want the ops Resume endpoint", stub.path)
	}
	if got := stub.field("kind"); got != "runs" {
		t.Errorf("kind = %v, want runs", got)
	}
	if !strings.Contains(out, "resumed all runs globally") {
		t.Errorf("output = %q, want the resume confirmation", out)
	}
}

// TestControlListCallsOpsEndpoint proves `artctl control list` reaches the ops
// List endpoint and renders the switches the service returned.
func TestControlListCallsOpsEndpoint(t *testing.T) {
	stub := &stubOpsServer{}
	url := startOpsStub(t, stub)
	out, err := runArtctl(t, "control", "list", "--api", url)
	if err != nil {
		t.Fatalf("control list: %v", err)
	}
	if want := "/laenenai.agentruntime.ops.v1.SwitchService/List"; stub.path != want {
		t.Errorf("dialled %q, want the ops List endpoint", stub.path)
	}
	if !strings.Contains(out, "KIND") {
		t.Errorf("output = %q, want the switch table's header", out)
	}
}

// TestOldControlWordsRemoved proves the pre-O-5 command words are gone:
// nothing is deployed, so kill, resume and controls answer unknown command
// rather than silently meaning the new control group. The dead --api keeps a
// future regression from dialling anywhere real.
func TestOldControlWordsRemoved(t *testing.T) {
	t.Parallel()
	for _, word := range []string{"kill", "resume", "controls"} {
		_, err := runArtctl(t, word, "tool", "python", "--reason", "x", "--api", "http://127.0.0.1:1")
		if err == nil {
			t.Fatalf("%s: want an error", word)
		}
		if !strings.Contains(err.Error(), "unknown command") {
			t.Errorf("%s: error = %v, want unknown command", word, err)
		}
	}
}

// TestControlGroupUsage proves the control group names its subcommands when
// it gets none or one it does not know.
func TestControlGroupUsage(t *testing.T) {
	t.Parallel()
	for _, tt := range []struct {
		name string
		args []string
		want string
	}{
		{name: "no subcommand", args: []string{"control"}, want: "stop"},
		{name: "unknown subcommand", args: []string{"control", "pause"}, want: `unknown control command "pause"`},
	} {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			_, err := runArtctl(t, tt.args...)
			if err == nil {
				t.Fatal("want an error")
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Errorf("error = %v, want it to contain %q", err, tt.want)
			}
		})
	}
}

// TestOperatorCertEnvPair proves the operator client-certificate environment
// is all or nothing, and the error names both variables.
func TestOperatorCertEnvPair(t *testing.T) {
	t.Setenv("ARTCTL_CLIENT_CERT", "operator.crt")
	t.Setenv("ARTCTL_CLIENT_CERT_KEY", "")
	_, err := runArtctl(t, "control", "list")
	if err == nil {
		t.Fatal("want an error for a half pair")
	}
	for _, name := range []string{"ARTCTL_CLIENT_CERT", "ARTCTL_CLIENT_CERT_KEY"} {
		if !strings.Contains(err.Error(), name) {
			t.Errorf("error = %v, want it to name %s", err, name)
		}
	}
}

// TestControlStopNamesTheFixOnRefusal proves a refused operator credential
// comes back as one error that names the fix (the loopback rule in
// development, the pinned certificate in production).
func TestControlStopNamesTheFixOnRefusal(t *testing.T) {
	stub := &stubOpsServer{refuse: true}
	url := startOpsStub(t, stub)
	_, err := runArtctl(t, "control", "stop", "runs", "--reason", "x", "--api", url)
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "operator credential") || !strings.Contains(err.Error(), "ARTCTL_CLIENT_CERT") {
		t.Errorf("error = %v, want it to name the operator-credential fix", err)
	}
}
