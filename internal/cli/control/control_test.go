package control_test

import (
	"bytes"
	"context"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"

	"github.com/laenenai/agent-runtime/internal/cli/control"
	v1 "github.com/laenenai/agent-runtime/sdk/go/gen/laenenai/agentruntime/v1"
)

// fakeClient records the request it was asked to send.
type fakeClient struct {
	stop    *v1.StopRequest
	resume  *v1.ResumeRequest
	list    *v1.ListRequest
	headers http.Header
	err     error
}

func (f *fakeClient) Stop(_ context.Context, req *connect.Request[v1.StopRequest]) (*connect.Response[v1.StopResponse], error) {
	f.stop = req.Msg
	f.headers = req.Header()
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&v1.StopResponse{}), nil
}

func (f *fakeClient) Resume(_ context.Context, req *connect.Request[v1.ResumeRequest]) (*connect.Response[v1.ResumeResponse], error) {
	f.resume = req.Msg
	f.headers = req.Header()
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&v1.ResumeResponse{}), nil
}

func (f *fakeClient) List(_ context.Context, req *connect.Request[v1.ListRequest]) (*connect.Response[v1.ListResponse], error) {
	f.list = req.Msg
	f.headers = req.Header()
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&v1.ListResponse{}), nil
}

// ApplyAppControl completes the generated client interface; artctl does not
// send App control commands.
func (f *fakeClient) ApplyAppControl(_ context.Context, _ *connect.Request[v1.ApplyAppControlRequest]) (*connect.Response[v1.ApplyAppControlResponse], error) {
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&v1.ApplyAppControlResponse{}), nil
}

// TestKillCommandBuildsRequest proves artctl kill turns its positional kind and
// name, --tenant, --reason and --for into one StopRequest with the development
// headers.
func TestKillCommandBuildsRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		args     []string
		want     *v1.StopRequest
		wantRole string
	}{
		{
			name: "a tenant tool for two hours",
			args: []string{"tool", "python", "--tenant", "t1", "--issuer", "https://a.example", "--reason", "INC-2041 duplicate bookings", "--for", "2h"},
			want: &v1.StopRequest{
				Kind: "tool", Name: "python", Tenant: "t1", Issuer: "https://a.example",
				Reason: "INC-2041 duplicate bookings", DurationSec: 7200,
			},
			wantRole: control.DefaultRole,
		},
		{
			name: "all runs globally",
			args: []string{"runs", "--reason", "suspected prompt injection"},
			want: &v1.StopRequest{
				Kind: "runs", Name: "", Tenant: "", Reason: "suspected prompt injection",
			},
			wantRole: control.DefaultRole,
		},
		{
			name: "a model name with a slash and a tenant admin",
			args: []string{"model", "zai-org/GLM-5.3", "--tenant", "t1", "--issuer", "https://a.example", "--reason", "cost", "--user", "op", "--role", "tenant-admin"},
			want: &v1.StopRequest{
				Kind: "model", Name: "zai-org/GLM-5.3", Tenant: "t1", Issuer: "https://a.example", Reason: "cost",
			},
			wantRole: "tenant-admin",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeClient{}
			var out bytes.Buffer
			cfg := control.Config{API: "http://example.test", User: "op", Role: control.DefaultRole}
			ctx := context.Background()

			err := control.Kill(ctx, cfg, tt.args, &out, func(base string) control.Client {
				if base != "http://example.test" {
					t.Errorf("dialled %q, want the configured API", base)
				}
				return fake
			})
			if err != nil {
				t.Fatalf("Kill: %v", err)
			}
			if fake.stop == nil {
				t.Fatal("Kill sent no request")
			}
			if got := fake.stop; got.GetKind() != tt.want.GetKind() ||
				got.GetName() != tt.want.GetName() ||
				got.GetTenant() != tt.want.GetTenant() ||
				got.GetIssuer() != tt.want.GetIssuer() ||
				got.GetReason() != tt.want.GetReason() ||
				got.GetDurationSec() != tt.want.GetDurationSec() {
				t.Errorf("StopRequest = %+v, want %+v", got, tt.want)
			}
			if got := fake.headers.Get("X-Role"); got != tt.wantRole {
				t.Errorf("X-Role = %q, want %q", got, tt.wantRole)
			}
			if got := fake.headers.Get("X-Tenant"); got != tt.want.GetTenant() {
				t.Errorf("X-Tenant = %q, want %q", got, tt.want.GetTenant())
			}
			wantUser := "op"
			if got := fake.headers.Get("X-User"); got != wantUser {
				t.Errorf("X-User = %q, want %q", got, wantUser)
			}
		})
	}
}

// TestKillCommandValidatesLocally proves a malformed command is refused before
// a request is built.
func TestKillCommandValidatesLocally(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
	}{
		{name: "no kind", args: []string{"--reason", "x"}},
		{name: "unknown kind", args: []string{"everything", "python", "--reason", "x"}},
		{name: "tool without a name", args: []string{"tool", "--reason", "x"}},
		{name: "runs with a name", args: []string{"runs", "python", "--reason", "x"}},
		{name: "no reason", args: []string{"tool", "python"}},
		{name: "invalid tenant", args: []string{"tool", "python", "--tenant", "a.b", "--reason", "x"}},
		{name: "negative duration", args: []string{"tool", "python", "--reason", "x", "--for", "-1h"}},
		{name: "duration over 30 days", args: []string{"tool", "python", "--reason", "x", "--for", "744h"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fake := &fakeClient{}
			var out bytes.Buffer
			err := control.Kill(context.Background(), control.Config{API: "http://example.test"}, tt.args, &out,
				func(string) control.Client { return fake })
			if err == nil {
				t.Fatal("want an error")
			}
			if fake.stop != nil {
				t.Errorf("sent a request despite the error: %+v", fake.stop)
			}
		})
	}
}

// TestReasonSecretWarning proves a suspicious reason is flagged without the
// warning repeating the value it warns about.
func TestReasonSecretWarning(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		reason string
		warn   bool
	}{
		{name: "token", reason: "the API token leaked", warn: true},
		{name: "password", reason: "password: hunter2", warn: true},
		{name: "key assignment", reason: "key=redacted-value", warn: true},
		{name: "base64 run", reason: "saw dGhpcyBpcyBhIHNlY3JldCB0b2tlbiB2YWx1ZQ== in the log", warn: true},
		{name: "incident id", reason: "INC-2041 duplicate bookings", warn: false},
		{name: "normal sentence", reason: "suspected prompt injection from a customer", warn: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := control.SecretWarning(tt.reason)
			if (got != "") != tt.warn {
				t.Fatalf("SecretWarning(%q) = %q, want warning %v", tt.reason, got, tt.warn)
			}
			if got != "" && strings.Contains(got, tt.reason) {
				t.Errorf("warning %q repeats the reason", got)
			}
		})
	}
}

// TestTenantRequiresIssuer proves a tenant-scoped stop cannot be validated
// without the issuer the tenant key is derived from.
func TestTenantRequiresIssuer(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{}
	var out bytes.Buffer
	err := control.Kill(context.Background(), control.Config{API: "http://example.test"},
		[]string{"tool", "python", "--tenant", "t1", "--reason", "x"}, &out,
		func(string) control.Client { return fake })
	if err == nil {
		t.Fatal("want an error without --issuer")
	}
	if !strings.Contains(err.Error(), "issuer") {
		t.Errorf("error = %q, want it to name the missing issuer", err)
	}
	if fake.stop != nil {
		t.Errorf("sent a request despite the error: %+v", fake.stop)
	}
}

// TestResumeCommandSendsIssuer proves a tenant-scoped resume carries the issuer
// its tenant key is derived from.
func TestResumeCommandSendsIssuer(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{}
	var out bytes.Buffer
	err := control.Resume(context.Background(), control.Config{API: "http://example.test"},
		[]string{"runs", "--tenant", "t1", "--issuer", "https://a.example"}, &out,
		func(string) control.Client { return fake })
	if err != nil {
		t.Fatalf("Resume: %v", err)
	}
	if fake.resume == nil {
		t.Fatal("Resume sent no request")
	}
	if got := fake.resume.GetIssuer(); got != "https://a.example" {
		t.Errorf("Resume issuer = %q, want the named issuer", got)
	}
}

// TestControlsCommandRequiresAndSendsIssuer proves a tenant-scoped list names
// its issuer, and that leaving it out is refused before a request is sent.
func TestControlsCommandRequiresAndSendsIssuer(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := control.Controls(context.Background(), control.Config{API: "http://example.test"},
		[]string{"--tenant", "t1"}, &out, func(string) control.Client { return &fakeClient{} }); err == nil {
		t.Fatal("Controls without --issuer: want an error")
	}

	fake := &fakeClient{}
	if err := control.Controls(context.Background(), control.Config{API: "http://example.test"},
		[]string{"--tenant", "t1", "--issuer", "https://a.example"}, &out,
		func(string) control.Client { return fake }); err != nil {
		t.Fatalf("Controls: %v", err)
	}
	if fake.list == nil {
		t.Fatal("Controls sent no request")
	}
	if got := fake.list.GetIssuer(); got != "https://a.example" {
		t.Errorf("List issuer = %q, want the named issuer", got)
	}
}

// TestKillWarnsAboutASecret proves the warning reaches the user and still does
// not print the reason.
func TestKillWarnsAboutASecret(t *testing.T) {
	t.Parallel()

	const secret = "password: hunter2"
	fake := &fakeClient{}
	var out bytes.Buffer
	err := control.Kill(context.Background(), control.Config{API: "http://example.test"},
		[]string{"tool", "python", "--reason", secret}, &out,
		func(string) control.Client { return fake })
	if err != nil {
		t.Fatalf("Kill: %v", err)
	}
	if !strings.Contains(out.String(), "secret") {
		t.Errorf("output = %q, want a secret warning", out.String())
	}
	if strings.Contains(out.String(), "hunter2") {
		t.Errorf("output %q repeats the secret", out.String())
	}
	if fake.stop.GetReason() != secret {
		t.Errorf("sent reason = %q, want the operator's reason", fake.stop.GetReason())
	}
}
