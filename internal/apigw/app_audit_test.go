package apigw_test

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/nats-io/nats.go/jetstream"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/audit"
	"github.com/laenenai/agent-runtime/internal/inputfetch"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

type appAuditMessage struct {
	subject string
	msgID   string
	data    []byte
}

func appAuditMessagesOn(ctx context.Context, t *testing.T, js jetstream.JetStream, subject string) []appAuditMessage {
	t.Helper()
	stream, err := js.Stream(ctx, natsx.StreamAuditEvents)
	if err != nil {
		t.Fatalf("audit stream: %v", err)
	}
	info, err := stream.Info(ctx)
	if err != nil {
		t.Fatalf("audit stream info: %v", err)
	}
	var out []appAuditMessage
	for seq := uint64(1); seq <= info.State.LastSeq; seq++ {
		msg, err := stream.GetMsg(ctx, seq)
		if err != nil {
			t.Fatalf("audit message %d: %v", seq, err)
		}
		if msg.Subject == subject {
			out = append(out, appAuditMessage{subject: msg.Subject, msgID: msg.Header.Get("Nats-Msg-Id"), data: msg.Data})
		}
	}
	return out
}

// newAppInputAuditFixture creates an app SendMessage fixture with one readable
// input URL. The URL is returned so its bearer-looking query can be checked
// against the complete audit JSON.
func newAppInputAuditFixture(t *testing.T, body []byte) (*appSendFixture, *v1.InputFile, string) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatalf("parse input URL: %v", err)
	}
	inputs := inputfetch.New(inputfetch.Config{AllowedHosts: []string{u.Hostname()}, AllowPrivate: true})
	_, js := testenv.NATS(t)
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "public"})
	f := newAppSendFixtureWithCapabilities(t, js, stored, true, false, func(cfg *apigw.Config) {
		cfg.Inputs = inputs
	})
	sum := sha256.Sum256(body)
	file := &v1.InputFile{
		Name: "report.txt", Url: srv.URL + "/report.txt?token=SECRETMARKER-app-audit",
		Sha256: hex.EncodeToString(sum[:]), Level: "public",
	}
	return f, file, srv.URL
}

func appInputToken(t *testing.T, f *appSendFixture, file *v1.InputFile, body []byte) string {
	t.Helper()
	sum := sha256.Sum256(body)
	entry := appauth.InputEntry{
		Set: "input", Name: file.GetName(), SHA256: hex.EncodeToString(sum[:]),
		Label: labels.Label{Level: "public"},
	}
	return f.message("s1", "t1", 1, inputsDigest(t, entry), userMessages("read")...)
}

// TestAppSendPublishesInputAudit proves app intake uses the returned run id and
// derived internal thread id, and never serializes the source URL.
func TestAppSendPublishesInputAudit(t *testing.T) {
	t.Parallel()
	body := []byte("app audit input body\n")
	f, file, sourceURL := newAppInputAuditFixture(t, body)
	token := appInputToken(t, f, file, body)
	ctx, cancel := appTestContext(t)
	defer cancel()
	res, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1", Messages: userMessages("read"), InputFiles: []*v1.InputFile{file},
	}))
	if err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	if got := res.Msg.GetRunId(); got != "r1" {
		t.Fatalf("run id = %q, want r1", got)
	}

	key := tenancy.KeyFor(appSendIssuer, "t1")
	msgs := appAuditMessagesOn(ctx, t, f.js, audit.InputSubject(key))
	if len(msgs) != 1 {
		t.Fatalf("input audit records = %d, want exactly one", len(msgs))
	}
	var rec audit.InputRecord
	if err := json.Unmarshal(msgs[0].data, &rec); err != nil {
		t.Fatalf("decode input audit record: %v", err)
	}
	wantThread := appauth.InternalThreadID(appSendIssuer, "s1")
	if rec.Schema != audit.InputSchema || rec.TenantKey != key || rec.Thread != wantThread || rec.Run != "r1" {
		t.Errorf("record identity = %q/%s/%q/%q, want %q/%s/%q/r1", rec.Schema, rec.TenantKey, rec.Thread, rec.Run, audit.InputSchema, key, wantThread)
	}
	wantSHA := sha256.Sum256(body)
	if len(rec.Files) != 1 || rec.Files[0].Name != "report.txt" || rec.Files[0].Size != int64(len(body)) || rec.Files[0].SHA256 != hex.EncodeToString(wantSHA[:]) {
		t.Errorf("files = %+v, want report.txt/%d/%x", rec.Files, len(body), wantSHA)
	}
	raw := string(msgs[0].data)
	for _, forbidden := range []string{sourceURL, "SECRETMARKER-app-audit", "token=", "url"} {
		if strings.Contains(raw, forbidden) {
			t.Errorf("input audit JSON contains %q: %s", forbidden, raw)
		}
	}
}

// TestAppSendWithoutInputsPublishesNoInputAudit proves staged dev content or an
// ordinary message cannot be mistaken for a fetched input record.
func TestAppSendWithoutInputsPublishesNoInputAudit(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	f := newAppSendFixture(t, js, storedSettings("t1", "s1", 1, labels.Label{Level: "public"}))
	token := f.message("s1", "t1", 1, "", userMessages("hello")...)
	ctx, cancel := appTestContext(t)
	defer cancel()
	if _, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1", Messages: userMessages("hello"),
	})); err != nil {
		t.Fatalf("SendMessage: %v", err)
	}
	key := tenancy.KeyFor(appSendIssuer, "t1")
	if msgs := appAuditMessagesOn(ctx, t, js, audit.InputSubject(key)); len(msgs) != 0 {
		t.Fatalf("input audit records = %d, want none", len(msgs))
	}
}

// TestAppSendRunStartFailurePublishesNoInputAudit proves files are audited only
// after Thread.Send has succeeded and returned a valid run id.
func TestAppSendRunStartFailurePublishesNoInputAudit(t *testing.T) {
	t.Parallel()
	body := []byte("app audit input body\n")
	f, file, _ := newAppInputAuditFixture(t, body)
	f.sender.sendErr = errors.New("apigw_test: run start failed")
	token := appInputToken(t, f, file, body)
	ctx, cancel := appTestContext(t)
	defer cancel()
	if _, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId: "s1", Messages: userMessages("read"), InputFiles: []*v1.InputFile{file},
	})); err == nil {
		t.Fatal("SendMessage succeeded, want run-start failure")
	}
	key := tenancy.KeyFor(appSendIssuer, "t1")
	if msgs := appAuditMessagesOn(ctx, t, f.js, audit.InputSubject(key)); len(msgs) != 0 {
		t.Fatalf("input audit records = %d after failed run start, want none", len(msgs))
	}
}
