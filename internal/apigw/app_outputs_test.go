package apigw_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"connectrpc.com/connect"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	threadsv1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/threads/v1"
	v1 "github.com/laenenai/agent-runtime/gen/go/laenenai/agentruntime/v1"
	"github.com/laenenai/agent-runtime/internal/agex"
	"github.com/laenenai/agent-runtime/internal/apigw"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/labels"
	"github.com/laenenai/agent-runtime/internal/outputgrant"
)

// testOutputGrant builds a valid threads.v1 output grant for s3.example with a
// whole-second expiry.
func testOutputGrant(t *testing.T) *threadsv1.OutputGrant {
	t.Helper()
	identity, err := agex.Generate()
	if err != nil {
		t.Fatalf("generate identity: %v", err)
	}
	expires := time.Now().Add(time.Minute).UTC().Truncate(time.Second)
	return &threadsv1.OutputGrant{
		Url: "https://s3.example/app-artifacts",
		Fields: []*threadsv1.FormField{
			{Name: "key", Value: "runs/r1/${filename}"},
			{Name: "policy", Value: "eyJleHBpcmF0aW9uIjoiMjAyNi0xMi0xOFQxMjowMDowMFoifQ=="},
		},
		MaxBytes:  1 << 20,
		Expires:   timestamppb.New(expires),
		Recipient: agex.Recipient(identity),
	}
}

// outputsDigestOf computes the contract's outputs digest for a threads.v1 grant.
func outputsDigestOf(t *testing.T, g *threadsv1.OutputGrant) string {
	t.Helper()
	fields := make([]appauth.DigestFormField, 0, len(g.GetFields()))
	for _, f := range g.GetFields() {
		fields = append(fields, appauth.DigestFormField{Name: f.GetName(), Value: f.GetValue()})
	}
	digest, err := appauth.OutputsDigest(appauth.DigestOutputGrant{
		URL:         g.GetUrl(),
		Fields:      fields,
		MaxBytes:    g.GetMaxBytes(),
		ExpiresUnix: g.GetExpires().AsTime().Unix(),
		Recipient:   g.GetRecipient(),
	})
	if err != nil {
		t.Fatalf("OutputsDigest: %v", err)
	}
	return digest
}

func testGrantUploader() *outputgrant.Uploader {
	return outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{"s3.example"},
	})
}

// TestOutputGrantWithoutClaimRefused (HIS-10) proves an output grant without
// the message token's outputs claim is refused as unauthenticated and starts no
// run.
func TestOutputGrantWithoutClaimRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
		cfg.OutputGrants = testGrantUploader()
	})
	grant := testOutputGrant(t)
	token := f.message("s1", "t1", 1, "", userMessages("export it")...)
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:    "s1",
		Messages:    userMessages("export it"),
		OutputGrant: grant,
	}))
	if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
		t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with an output grant the token did not bind")
	}
}

// TestOutputsClaimWithoutGrantRefused (HIS-10) proves an outputs claim without
// a request grant is refused, and so is a request whose grant does not match
// the claim's digest.
func TestOutputsClaimWithoutGrantRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	grant := testOutputGrant(t)
	digest := outputsDigestOf(t, grant)
	messages := messagesDigestOf(t, userMessages("export it"))

	t.Run("claim without grant", func(t *testing.T) {
		t.Parallel()
		f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
			cfg.OutputGrants = testGrantUploader()
		})
		token := f.messageWithDigests("s1", "t1", 1, "", messages, digest)
		ctx, cancel := appTestContext(t)
		defer cancel()
		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId: "s1",
			Messages: userMessages("export it"),
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with an outputs claim and no grant")
		}
	})

	t.Run("mismatched digest", func(t *testing.T) {
		t.Parallel()
		f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
			cfg.OutputGrants = testGrantUploader()
		})
		token := f.messageWithDigests("s1", "t1", 1, "", messages, digest)
		changed := proto.Clone(grant).(*threadsv1.OutputGrant)
		changed.Fields[0].Value = "runs/other/${filename}"
		ctx, cancel := appTestContext(t)
		defer cancel()
		_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
			ThreadId:    "s1",
			Messages:    userMessages("export it"),
			OutputGrant: changed,
		}))
		if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
			t.Fatalf("changed grant code = %v, want Unauthenticated (err: %v)", code, err)
		}
		if f.sender.started() {
			t.Error("the run started with a mismatched outputs digest")
		}
	})
}

// TestOutputGrantRefusedWithFiles (HIS-10) proves an app with the files
// capability that sends an output grant is refused as invalid_argument.
func TestOutputGrantRefusedWithFiles(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithCapabilities(t, nil, stored, false, true, func(cfg *apigw.Config) {
		cfg.OutputGrants = testGrantUploader()
	})
	grant := testOutputGrant(t)
	token := f.messageWithDigests("s1", "t1", 1, "", messagesDigestOf(t, userMessages("export it")), outputsDigestOf(t, grant))
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:    "s1",
		Messages:    userMessages("export it"),
		OutputGrant: grant,
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with an output grant for an app with files")
	}
}

// TestEmptyDigestMemberRefused (HIS-10) proves present-but-empty inputs and
// outputs claims are refused as unauthenticated.
func TestEmptyDigestMemberRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	for _, member := range []string{"inputs", "outputs"} {
		member := member
		t.Run(member, func(t *testing.T) {
			t.Parallel()
			f := newAppSendFixture(t, nil, stored)
			claims := messageClaimsWithoutMessages("s1", "t1", 1)
			claims["messages"] = messagesDigestOf(t, userMessages("hi"))
			claims[member] = ""
			token := f.app.SignMessageClaims(claims)
			ctx, cancel := appTestContext(t)
			defer cancel()
			_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
				ThreadId: "s1",
				Messages: userMessages("hi"),
			}))
			if code := connect.CodeOf(err); code != connect.CodeUnauthenticated {
				t.Fatalf("code = %v, want Unauthenticated (err: %v)", code, err)
			}
			if f.sender.started() {
				t.Errorf("the run started with %s present but empty", member)
			}
		})
	}
}

// TestSendMessageRequestShape (HIS-9) proves the request-shape rules hold for
// every app, with and without context.
func TestSendMessageRequestShape(t *testing.T) {
	t.Parallel()
	const emptyContinuation = "sha256:f4c58647ca26dc59ce0cd08d2f55ecf9d9cff4cce9b050e98b7f641d3a16b822"
	for _, hasContext := range []bool{true, false} {
		name := "without_context"
		if hasContext {
			name = "with_context"
		}
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
			newFixture := func(t *testing.T) *appSendFixture {
				return newAppSendFixtureWithCapabilities(t, nil, stored, hasContext, false, nil)
			}

			t.Run("empty request", func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuation)
				ctx, cancel := appTestContext(t)
				defer cancel()
				_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
					ThreadId: "s1",
				}))
				if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
					t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
				}
				if f.sender.started() {
					t.Error("the run started from an empty request")
				}
			})

			t.Run("continuation with message", func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuation)
				ctx, cancel := appTestContext(t)
				defer cancel()
				_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
					ThreadId: "s1",
					Messages: userMessages("hi"),
					Continuation: &threadsv1.Continuation{
						PrevRunId:   "r0",
						AppApproval: "compact-app-approval-jws",
					},
				}))
				if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
					t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
				}
				if f.sender.started() {
					t.Error("the run started from a continuation carrying a message")
				}
			})

			t.Run("continuation with input files", func(t *testing.T) {
				t.Parallel()
				f := newFixture(t)
				token := f.messageWithDigest("s1", "t1", 1, "", emptyContinuation)
				ctx, cancel := appTestContext(t)
				defer cancel()
				_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
					ThreadId: "s1",
					InputFiles: []*v1.InputFile{{
						Name:   "a.txt",
						Url:    "https://s3.example/a.txt",
						Sha256: "abababababababababababababababababababababababababababababababab",
						Level:  "internal",
					}},
					Continuation: &threadsv1.Continuation{
						PrevRunId:   "r0",
						AppApproval: "compact-app-approval-jws",
					},
				}))
				if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
					t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
				}
				if f.sender.started() {
					t.Error("the run started from a continuation carrying input files")
				}
			})
		})
	}
}

// TestOutputGrantExpiresWithNanosRefused proves a grant whose expires has a
// non-zero nanosecond part is refused invalid_argument before any run starts.
func TestOutputGrantExpiresWithNanosRefused(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
		cfg.OutputGrants = testGrantUploader()
	})
	whole := testOutputGrant(t)
	nanos := proto.Clone(whole).(*threadsv1.OutputGrant)
	nanos.Expires = timestamppb.New(whole.GetExpires().AsTime().Add(500 * time.Millisecond))
	messages := userMessages("export it")
	token := f.messageWithDigests("s1", "t1", 1, "",
		messagesDigestOf(t, messages), outputsDigestOf(t, whole))
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:    "s1",
		Messages:    messages,
		OutputGrant: nanos,
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with a grant whose expires has non-zero nanos")
	}
}

// TestOutputGrantRepeatedFieldName (HIS-10) proves a grant that names the same
// form field twice is refused invalid_argument: the contract says the field
// names are unique.
func TestOutputGrantRepeatedFieldName(t *testing.T) {
	t.Parallel()
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
		cfg.OutputGrants = testGrantUploader()
	})
	whole := testOutputGrant(t)
	repeated := proto.Clone(whole).(*threadsv1.OutputGrant)
	repeated.Fields = append(repeated.Fields, &threadsv1.FormField{Name: "policy", Value: "changed"})
	messages := userMessages("export it")
	token := f.messageWithDigests("s1", "t1", 1, "",
		messagesDigestOf(t, messages), outputsDigestOf(t, whole))
	ctx, cancel := appTestContext(t)
	defer cancel()

	_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
		ThreadId:    "s1",
		Messages:    messages,
		OutputGrant: repeated,
	}))
	if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
		t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
	}
	if f.sender.started() {
		t.Error("the run started with a grant that repeats a form field name")
	}
}

// TestCheckOutputGrantErrorsNoURL proves no checkOutputGrant refusal carries
// the grant URL or any of its signed field values.
func TestCheckOutputGrantErrorsNoURL(t *testing.T) {
	t.Parallel()
	const (
		urlMarker   = "URL-SECRET-91ab"
		fieldMarker = "FIELD-SECRET-72cd"
	)
	stored := storedSettings("t1", "s1", 1, labels.Label{Level: "internal"})
	messages := userMessages("export it")
	uploader := outputgrant.NewUploader(outputgrant.Config{
		RequireEncryption: true,
		AllowedHosts:      []string{"s3.example"},
	})
	cases := []struct {
		name   string
		mutate func(*threadsv1.OutputGrant)
	}{
		{
			name: "host not allowed",
			mutate: func(g *threadsv1.OutputGrant) {
				g.Url = "https://elsewhere.example/app?token=" + urlMarker
			},
		},
		{
			name: "http without AllowPrivate",
			mutate: func(g *threadsv1.OutputGrant) {
				g.Url = "http://s3.example/app?token=" + urlMarker
			},
		},
		{
			name: "userinfo",
			mutate: func(g *threadsv1.OutputGrant) {
				g.Url = "https://user:" + fieldMarker + "@s3.example/app"
			},
		},
		{
			name: "max_bytes above 5 GiB",
			mutate: func(g *threadsv1.OutputGrant) {
				g.Url = "https://s3.example/app?token=" + urlMarker
				g.MaxBytes = 5368709121
				g.Fields[1].Value = fieldMarker
			},
		},
		{
			name: "missing key field",
			mutate: func(g *threadsv1.OutputGrant) {
				g.Url = "https://s3.example/app?token=" + urlMarker
				g.Fields = []*threadsv1.FormField{{Name: "policy", Value: fieldMarker}}
			},
		},
		{
			name: "bad recipient",
			mutate: func(g *threadsv1.OutputGrant) {
				g.Url = "https://s3.example/app?token=" + urlMarker
				g.Fields[1].Value = fieldMarker
				g.Recipient = "not-an-age-key-" + fieldMarker
			},
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newAppSendFixtureWithCapabilities(t, nil, stored, false, false, func(cfg *apigw.Config) {
				cfg.OutputGrants = uploader
			})
			grant := testOutputGrant(t)
			grant.Fields[0].Value = "runs/r1/${filename}"
			tc.mutate(grant)
			token := f.messageWithDigests("s1", "t1", 1, "",
				messagesDigestOf(t, messages), outputsDigestOf(t, grant))
			ctx, cancel := appTestContext(t)
			defer cancel()
			_, err := f.clients.app.SendMessage(ctx, appThreadRequest(token, &threadsv1.SendMessageRequest{
				ThreadId:    "s1",
				Messages:    messages,
				OutputGrant: grant,
			}))
			if code := connect.CodeOf(err); code != connect.CodeInvalidArgument {
				t.Fatalf("code = %v, want InvalidArgument (err: %v)", code, err)
			}
			if f.sender.started() {
				t.Error("the run started with an invalid output grant")
			}
			for _, text := range []string{err.Error(), fmt.Sprintf("%+v", err)} {
				if strings.Contains(text, urlMarker) || strings.Contains(text, fieldMarker) ||
					strings.Contains(text, grant.GetUrl()) {
					t.Errorf("the error carries the URL or a field value: %s", text)
				}
			}
		})
	}
}
