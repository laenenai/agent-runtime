package control_test

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"strings"
	"testing"

	"connectrpc.com/connect"

	opsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/ops/v1"
	"github.com/laenenai/agent-runtime/internal/opscli/control"
)

// fakeClient records the request it was asked to send.
type fakeClient struct {
	stop    *opsv1.StopRequest
	resume  *opsv1.ResumeRequest
	list    *opsv1.ListRequest
	headers http.Header
	err     error
}

func (f *fakeClient) Stop(_ context.Context, req *connect.Request[opsv1.StopRequest]) (*connect.Response[opsv1.StopResponse], error) {
	f.stop = req.Msg
	f.headers = req.Header()
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&opsv1.StopResponse{}), nil
}

func (f *fakeClient) Resume(_ context.Context, req *connect.Request[opsv1.ResumeRequest]) (*connect.Response[opsv1.ResumeResponse], error) {
	f.resume = req.Msg
	f.headers = req.Header()
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&opsv1.ResumeResponse{}), nil
}

func (f *fakeClient) List(_ context.Context, req *connect.Request[opsv1.ListRequest]) (*connect.Response[opsv1.ListResponse], error) {
	f.list = req.Msg
	f.headers = req.Header()
	if f.err != nil {
		return nil, f.err
	}
	return connect.NewResponse(&opsv1.ListResponse{}), nil
}

// TestStopCommandBuildsRequest proves `artctl control stop` turns its positional kind and
// name, --tenant, --reason and --for into one ops StopRequest, and that the CLI
// sends no identity header at all: the operator's scope comes from the
// gateway's registry, never from the request.
func TestStopCommandBuildsRequest(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []string
		want *opsv1.StopRequest
	}{
		{
			name: "a tenant tool for two hours",
			args: []string{"tool", "python", "--tenant", "t1", "--issuer", "https://a.example", "--reason", "INC-2041 duplicate bookings", "--for", "2h"},
			want: &opsv1.StopRequest{
				Kind: "tool", Name: "python", Tenant: "t1", Issuer: "https://a.example",
				Reason: "INC-2041 duplicate bookings", DurationSec: 7200,
			},
		},
		{
			name: "all runs globally",
			args: []string{"runs", "--reason", "suspected prompt injection"},
			want: &opsv1.StopRequest{
				Kind: "runs", Name: "", Tenant: "", Reason: "suspected prompt injection",
			},
		},
		{
			name: "a model name with a slash",
			args: []string{"model", "zai-org/GLM-5.3", "--tenant", "t1", "--issuer", "https://a.example", "--reason", "cost"},
			want: &opsv1.StopRequest{
				Kind: "model", Name: "zai-org/GLM-5.3", Tenant: "t1", Issuer: "https://a.example", Reason: "cost",
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			fake := &fakeClient{}
			var out bytes.Buffer
			cfg := control.Config{API: "http://example.test"}
			ctx := context.Background()

			err := control.Stop(ctx, cfg, tt.args, &out, func(base string) control.Client {
				if base != "http://example.test" {
					t.Errorf("dialled %q, want the configured API", base)
				}
				return fake
			})
			if err != nil {
				t.Fatalf("Stop: %v", err)
			}
			if fake.stop == nil {
				t.Fatal("Stop sent no request")
			}
			if got := fake.stop; got.GetKind() != tt.want.GetKind() ||
				got.GetName() != tt.want.GetName() ||
				got.GetTenant() != tt.want.GetTenant() ||
				got.GetIssuer() != tt.want.GetIssuer() ||
				got.GetReason() != tt.want.GetReason() ||
				got.GetDurationSec() != tt.want.GetDurationSec() {
				t.Errorf("StopRequest = %+v, want %+v", got, tt.want)
			}
			for _, header := range []string{"X-Role", "X-Tenant", "X-User"} {
				if got := fake.headers.Get(header); got != "" {
					t.Errorf("%s = %q, want none: the operator's scope is never a request field", header, got)
				}
			}
		})
	}
}

// TestStopCommandValidatesLocally proves a malformed command is refused before
// a request is built.
func TestStopCommandValidatesLocally(t *testing.T) {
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
			t.Parallel()
			fake := &fakeClient{}
			var out bytes.Buffer
			err := control.Stop(context.Background(), control.Config{API: "http://example.test"}, tt.args, &out,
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
			t.Parallel()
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
	err := control.Stop(context.Background(), control.Config{API: "http://example.test"},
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

// TestListCommandRequiresAndSendsIssuer proves a tenant-scoped list names
// its issuer, and that leaving it out is refused before a request is sent.
func TestListCommandRequiresAndSendsIssuer(t *testing.T) {
	t.Parallel()

	var out bytes.Buffer
	if err := control.List(context.Background(), control.Config{API: "http://example.test"},
		[]string{"--tenant", "t1"}, &out, func(string) control.Client { return &fakeClient{} }); err == nil {
		t.Fatal("List without --issuer: want an error")
	}

	fake := &fakeClient{}
	if err := control.List(context.Background(), control.Config{API: "http://example.test"},
		[]string{"--tenant", "t1", "--issuer", "https://a.example"}, &out,
		func(string) control.Client { return fake }); err != nil {
		t.Fatalf("List: %v", err)
	}
	if fake.list == nil {
		t.Fatal("Controls sent no request")
	}
	if got := fake.list.GetIssuer(); got != "https://a.example" {
		t.Errorf("List issuer = %q, want the named issuer", got)
	}
}

// TestStopWarnsAboutASecret proves the warning reaches the user and still does
// not print the reason.
func TestStopWarnsAboutASecret(t *testing.T) {
	t.Parallel()

	const secret = "password: hunter2"
	fake := &fakeClient{}
	var out bytes.Buffer
	err := control.Stop(context.Background(), control.Config{API: "http://example.test"},
		[]string{"tool", "python", "--reason", secret}, &out,
		func(string) control.Client { return fake })
	if err != nil {
		t.Fatalf("Stop: %v", err)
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

// TestRefusalNamesTheFix proves a refused operator credential comes back as
// one error that names the fix, without repeating any credential.
func TestRefusalNamesTheFix(t *testing.T) {
	t.Parallel()

	fake := &fakeClient{err: connect.NewError(connect.CodeUnauthenticated, errors.New("the operator credential was refused"))}
	var out bytes.Buffer
	err := control.Stop(context.Background(), control.Config{API: "http://example.test"},
		[]string{"runs", "--reason", "x"}, &out,
		func(string) control.Client { return fake })
	if err == nil {
		t.Fatal("want an error")
	}
	if !strings.Contains(err.Error(), "operator credential") || !strings.Contains(err.Error(), "ARTCTL_CLIENT_CERT") {
		t.Errorf("error = %v, want it to name the operator-credential fix", err)
	}
	if !strings.Contains(err.Error(), "unauthenticated") {
		t.Errorf("error = %v, want it to keep the gateway's refusal", err)
	}
}
