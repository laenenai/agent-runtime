package devreset_test

import (
	"context"
	"errors"
	"io"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/devreset"
	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

func TestRunDeletesAllDevAccounts(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	_, core := dev.Core(t)
	if _, err := core.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "ws-reset-test"}); err != nil {
		t.Fatalf("create workspace: %v", err)
	}
	if _, err := core.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "stage-reset-test"}); err != nil {
		t.Fatalf("create staging workspace: %v", err)
	}
	skillsAdmin, err := jetstream.New(dev.Connect(t, testenv.SkillStoreUser))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := skillsAdmin.CreateObjectStore(ctx, jetstream.ObjectStoreConfig{Bucket: "skills-reset-test"}); err != nil {
		t.Fatalf("create skill store: %v", err)
	}

	coreReset, err := jetstream.New(dev.Connect(t, "core-reset"))
	if err != nil {
		t.Fatal(err)
	}
	keysReset, err := jetstream.New(dev.Connect(t, "keys-reset"))
	if err != nil {
		t.Fatal(err)
	}
	skillsReset, err := jetstream.New(dev.Connect(t, "skills-reset"))
	if err != nil {
		t.Fatal(err)
	}
	// dev.Core provisions the app-control buckets in KEYS; stale cancels must
	// not survive a reset.
	for _, bucket := range []string{natsx.KVControls, natsx.KVAppCancels} {
		if _, err := core.KeyValue(ctx, bucket); err != nil {
			t.Fatalf("%s not provisioned before reset: %v", bucket, err)
		}
	}
	if err := devreset.Run(ctx, coreReset, keysReset, skillsReset, io.Discard); err != nil {
		t.Fatalf("reset: %v", err)
	}

	if _, err := core.Stream(ctx, natsx.StreamRunEvents); !errors.Is(err, jetstream.ErrStreamNotFound) {
		t.Fatalf("RUN_EVENTS survived reset: %v", err)
	}
	if _, err := core.ObjectStore(ctx, "ws-reset-test"); !errors.Is(err, jetstream.ErrBucketNotFound) {
		t.Fatalf("workspace survived reset: %v", err)
	}
	if _, err := core.ObjectStore(ctx, "stage-reset-test"); !errors.Is(err, jetstream.ErrBucketNotFound) {
		t.Fatalf("staging workspace survived reset: %v", err)
	}
	for _, bucket := range []string{natsx.KVControls, natsx.KVAppCancels} {
		if _, err := core.KeyValue(ctx, bucket); !errors.Is(err, jetstream.ErrBucketNotFound) {
			t.Fatalf("%s survived reset: %v", bucket, err)
		}
	}
	if names := streamNames(ctx, t, keysReset); len(names) != 0 {
		t.Fatalf("KEYS streams survived reset: %v", names)
	}
	if _, err := skillsAdmin.ObjectStore(ctx, "skills-reset-test"); !errors.Is(err, jetstream.ErrBucketNotFound) {
		t.Fatalf("skill store survived reset: %v", err)
	}
}

func TestResetAdminsAreDevOnlyAndServicesStayNarrow(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	for _, username := range []string{"core-reset", "keys-reset", "skills-reset"} {
		if !slices.Contains(dev.Users(), username) {
			t.Errorf("%s missing from the dev config", username)
			continue
		}
		permissions := dev.User(t, username).Permissions
		want := []string{"$JS.API.STREAM.NAMES", "$JS.API.STREAM.DELETE.*"}
		if permissions == nil || !reflect.DeepEqual(permissions.Publish.Allow, want) {
			t.Errorf("%s publish grants = %+v, want only list and delete", username, permissions)
		}
	}
	lab := testenv.NATSLabConfig(t)
	for _, username := range []string{"core-reset", "keys-reset", "skills-reset"} {
		if slices.Contains(lab.Users(), username) {
			t.Errorf("dev-only reset identity %s exists in the lab config", username)
		}
	}
	for _, tc := range []struct {
		user    string
		subject string
	}{
		{"apigw", "$JS.API.STREAM.NAMES"},
		{"apigw", "$JS.API.STREAM.DELETE.RUN_EVENTS"},
		{"runtime-skills", "$JS.API.STREAM.DELETE.OBJ_skills-reset-test"},
	} {
		t.Run(tc.user+"/"+strings.TrimPrefix(tc.subject, "$JS.API."), func(t *testing.T) {
			nc := dev.Connect(t, tc.user)
			if err := nc.Publish(tc.subject, []byte("{}")); err != nil {
				t.Fatal(err)
			}
			if err := nc.FlushTimeout(2 * time.Second); err != nil {
				t.Fatal(err)
			}
			if nc.LastError() == nil || !strings.Contains(nc.LastError().Error(), "Permissions Violation") {
				t.Fatalf("service identity gained reset permission: %v", nc.LastError())
			}
		})
	}
}

func streamNames(ctx context.Context, t *testing.T, js jetstream.JetStream) []string {
	t.Helper()
	var names []string
	lister := js.StreamNames(ctx)
	for name := range lister.Name() {
		names = append(names, name)
	}
	if err := lister.Err(); err != nil {
		t.Fatalf("list streams: %v", err)
	}
	return names
}
