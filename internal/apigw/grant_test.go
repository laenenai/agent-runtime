package apigw_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestSendMessageValidatesOutputGrant proves the gateway is the first fail
// closed point: a grant without the app's recipient is InvalidArgument with
// the design's phrase, a host outside OUTPUT_URL_HOSTS is refused, and a valid
// grant reaches the run unchanged.
func TestSendMessageValidatesOutputGrant(t *testing.T) {
	t.Parallel()
	_, js := testenv.NATS(t)
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	grants := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{"s3.example"},
	})
	fs := &fakeSender{runID: "r1"}
	c := newClients(t, apigw.Config{DevAuth: true, OutputGrants: grants}, js, fs)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	send := func(grant *v1.OutputGrant) error {
		_, err := c.threads.SendMessage(ctx, withDev(t, connect.NewRequest(&v1.SendMessageRequest{
			ThreadId:    "s1",
			Messages:    userMessages("export it"),
			OutputGrant: grant,
		}), "t1"))
		return err
	}
	valid := &v1.OutputGrant{
		Url:       "https://s3.example/app-artifacts",
		Fields:    map[string]string{"key": "dev/t/r/${filename}"},
		MaxBytes:  1 << 20,
		Expires:   timestamppb.New(time.Now().Add(time.Minute)),
		Recipient: agex.Recipient(identity),
	}

	withoutRecipient := proto.Clone(valid).(*v1.OutputGrant)
	withoutRecipient.Recipient = ""
	err = send(withoutRecipient)
	if err == nil {
		t.Fatal("a grant without a recipient was accepted")
	}
	var connectErr *connect.Error
	if !errors.As(err, &connectErr) || connectErr.Code() != connect.CodeInvalidArgument {
		t.Fatalf("error = %v, want InvalidArgument", err)
	}
	if !strings.Contains(err.Error(), "output grant needs a recipient key") {
		t.Errorf("error = %q, want the design's phrase", err)
	}

	outside := proto.Clone(valid).(*v1.OutputGrant)
	outside.Url = "https://elsewhere.example/app-artifacts"
	err = send(outside)
	if err == nil || !strings.Contains(err.Error(), "host is not allowed") {
		t.Fatalf("error = %v, want a host refusal", err)
	}

	if err := send(valid); err != nil {
		t.Fatalf("valid grant refused: %v", err)
	}
	got := fs.snapshot()
	if got.in.OutputGrant == nil {
		t.Fatal("the run input carries no output grant")
	}
	if got.in.OutputGrant.URL != valid.Url || got.in.OutputGrant.MaxBytes != valid.MaxBytes {
		t.Errorf("grant = %+v, want the request's", got.in.OutputGrant)
	}
	if got.in.OutputGrant.Recipient != valid.Recipient {
		t.Errorf("recipient = %q, want the request's", got.in.OutputGrant.Recipient)
	}
}
