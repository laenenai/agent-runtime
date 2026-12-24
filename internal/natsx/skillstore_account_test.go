package natsx_test

import (
	"bytes"
	"context"
	"errors"
	"slices"
	"testing"
	"time"

	"github.com/nats-io/nats.go/jetstream"

	"github.com/laenenai/agent-runtime/internal/natsx"
	"github.com/laenenai/agent-runtime/internal/testenv"
)

// TestRuntimeSkillsCannotDeleteSkillBucket proves that the production skill
// identity cannot remove a tenant's whole bucket. Outside deletion is an
// administrative operation, not part of the skill store's runtime permissions.
func TestRuntimeSkillsCannotDeleteSkillBucket(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	t.Cleanup(cancel)
	js, err := jetstream.New(dev.Connect(t, testenv.SkillStoreUser))
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}
	if _, err := natsx.SkillBucket(ctx, js, tenantKeyT1, testKeys(t)); err != nil {
		t.Fatalf("create bucket: %v", err)
	}

	assertPublishDenied(t, dev, testenv.SkillStoreUser,
		"$JS.API.STREAM.DELETE.OBJ_"+natsx.SkillBucketName(tenantKeyT1))
}

// TestSkillStoreAccountDevConfig (R3 Task 15, owner decision on I6) runs the
// real dev nats.conf. The skill store lives in its own SKILLS account, whose
// only production user is runtime-skills: that user can do the store's whole
// job, and no other production identity (the nodes, the bridge, the gateways,
// the runtime's own core identity) can see, write, read or purge a skills-*
// bucket, because in their account the stream does not exist. The other users
// are dev-only administrators for deletion tests and the development reset.
func TestSkillStoreAccountDevConfig(t *testing.T) {
	dev := testenv.NATSDevConfig(t)
	_, _ = dev.Core(t) // CORE has every runtime stream, as at startup.
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	km := testKeys(t)
	bucket := natsx.SkillBucketName(tenantKeyT1)
	stream := "OBJ_" + bucket
	name, _ := natsx.SkillObjectName(testSkillHash)
	body := []byte("bundle bytes")

	sjs, err := jetstream.New(dev.Connect(t, testenv.SkillStoreUser))
	if err != nil {
		t.Fatalf("jetstream: %v", err)
	}

	t.Run("SKILLS has only runtime and dev-only admin users", func(t *testing.T) {
		var skillsUsers []string
		for _, u := range dev.Options.Users {
			if u.Account != nil && u.Account.Name == "SKILLS" {
				skillsUsers = append(skillsUsers, u.Username)
			}
		}
		want := []string{testenv.SkillStoreUser, "skills-test-admin", "skills-reset"}
		if !slices.Equal(skillsUsers, want) {
			t.Fatalf("SKILLS users = %v, want %v", skillsUsers, want)
		}
	})
	t.Run("SKILLS has finite JetStream limits", func(t *testing.T) {
		info, err := sjs.AccountInfo(ctx)
		if err != nil {
			t.Fatalf("account info: %v", err)
		}
		if info.Limits.MaxStore <= 0 || info.Limits.MaxMemory != 0 {
			t.Fatalf("SKILLS limits = %d file, %d memory; want a finite file limit and no memory", info.Limits.MaxStore, info.Limits.MaxMemory)
		}
	})
	t.Run("runtime-skills sees no CORE stream", func(t *testing.T) {
		if _, err := sjs.Stream(ctx, natsx.StreamRunEvents); !errors.Is(err, jetstream.ErrStreamNotFound) {
			t.Fatalf("runtime-skills Stream(%s) = %v, want stream not found", natsx.StreamRunEvents, err)
		}
		for name := range sjs.StreamNames(ctx).Name() {
			t.Errorf("runtime-skills sees stream %s before any skill bucket exists", name)
		}
	})
	t.Run("runtime-skills does the store's work", func(t *testing.T) {
		store, err := natsx.SkillBucket(ctx, sjs, tenantKeyT1, km)
		if err != nil {
			t.Fatalf("create bucket: %v", err)
		}
		if err := store.Put(ctx, tenantKeyT1, testSkillHash, body, int64(len(body))); err != nil {
			t.Fatalf("put: %v", err)
		}
		if _, err := store.Stat(ctx, tenantKeyT1, testSkillHash); err != nil {
			t.Fatalf("stat: %v", err)
		}
		got, _, err := store.Get(ctx, tenantKeyT1, testSkillHash, 1<<20)
		if err != nil || !bytes.Equal(got, body) {
			t.Fatalf("get = %q, %v", got, err)
		}
		if err := store.Delete(ctx, tenantKeyT1, testSkillHash); err != nil {
			t.Fatalf("delete: %v", err)
		}
		if _, err := store.Stat(ctx, tenantKeyT1, testSkillHash); !errors.Is(err, jetstream.ErrObjectNotFound) {
			t.Fatalf("stat after delete = %v, want not found", err)
		}
		if err := store.Put(ctx, tenantKeyT1, testSkillHash, body, int64(len(body))); err != nil {
			t.Fatalf("put again: %v", err)
		}
	})

	others := 0
	for _, user := range dev.Users() {
		if user == testenv.SkillStoreUser {
			continue
		}
		others++
		t.Run(user, func(t *testing.T) {
			nc := dev.Connect(t, user)
			js, err := jetstream.New(nc)
			if err != nil {
				t.Fatalf("jetstream: %v", err)
			}
			octx, ocancel := context.WithTimeout(ctx, 2*time.Second)
			if _, err := js.ObjectStore(octx, bucket); err == nil {
				t.Errorf("%s opened %s", user, bucket)
			}
			ocancel()
			octx, ocancel = context.WithTimeout(ctx, 2*time.Second)
			if _, err := js.Stream(octx, stream); err == nil {
				t.Errorf("%s sees stream %s", user, stream)
			}
			ocancel()
			// Raw writes and a purge aimed at the skill store's subjects.
			_ = nc.Publish("$O."+bucket+".C.injected", []byte("injected"))
			_ = nc.Publish("$O."+bucket+".M.c2hhMjU2L2luamVjdGVk", []byte("{}"))
			if msg, err := nc.Request("$JS.API.STREAM.PURGE."+stream, nil, 2*time.Second); err == nil && bytes.Contains(msg.Data, []byte(`"success":true`)) {
				t.Errorf("%s purged %s", user, stream)
			}
			_ = nc.Flush()
		})
	}
	if others < 5 {
		t.Fatalf("only %d other users in the dev config; the account test covers nobody", others)
	}

	// The SKILLS account's store is untouched: the object is still there and
	// nothing was injected.
	raw, err := sjs.ObjectStore(ctx, bucket)
	if err != nil {
		t.Fatalf("skills account bucket: %v", err)
	}
	infos, err := raw.List(ctx)
	if err != nil {
		t.Fatalf("list: %v", err)
	}
	if len(infos) != 1 || infos[0].Name != name {
		names := make([]string, 0, len(infos))
		for _, info := range infos {
			names = append(names, info.Name)
		}
		t.Fatalf("skills bucket objects = %v, want only %s", names, name)
	}
}
