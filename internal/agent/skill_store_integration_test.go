package agent_test

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/agent"
	"github.com/laenenai/agent-runtime/internal/appauth"
	"github.com/laenenai/agent-runtime/internal/authn"
	"github.com/laenenai/agent-runtime/internal/runrecord"
	"github.com/laenenai/agent-runtime/internal/skills"
	"github.com/laenenai/agent-runtime/internal/tenancy"
	"github.com/laenenai/agent-runtime/internal/testenv"
	"github.com/laenenai/agent-runtime/internal/tools"
	"github.com/laenenai/agent-runtime/sdk/go/core/skillhash"
)

// nodeSource stands in for "whichever node runs this attempt": a test switches
// it from one node's layered source to another's between attempts.
type nodeSource struct{ current atomic.Pointer[skills.Source] }

func (n *nodeSource) use(src skills.Source) { n.current.Store(&src) }

func (n *nodeSource) Fetch(ctx context.Context, tk tenancy.Key, ref authn.SkillRef) (fs.FS, error) {
	return (*n.current.Load()).Fetch(ctx, tk, ref)
}

// downSource is a source that no longer serves anything, as after the signed
// URL expired; it counts the attempts.
type downSource struct{ calls atomic.Int32 }

func (d *downSource) Fetch(context.Context, tenancy.Key, authn.SkillRef) (fs.FS, error) {
	d.calls.Add(1)
	return nil, errors.New("skill source is down")
}

// TestSkillReplayOnFreshNodeUsesSharedStore (R3 Task 15): the first attempt
// loads an approved skill from its source on one node. The replay runs on a
// fresh node (empty local cache) whose source now fails: it loads the skill
// from the tenant's shared store with the same hash, the Task 9 replay check
// (the journaled name, hash and file digest) passes, and the run ends final
// with the skill in its prompt.
func TestSkillReplayOnFreshNodeUsesSharedStore(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	t.Cleanup(cancel)
	js := testenv.SkillStoreNATS(t)
	km := testenv.Keys(t)

	root := t.TempDir()
	dir := filepath.Join(root, "guarded")
	if err := os.MkdirAll(dir, 0o750); err != nil {
		t.Fatal(err)
	}
	doc := "---\nname: guarded\ndescription: The stored skill.\n---\nbody\n"
	if err := os.WriteFile(filepath.Join(dir, "SKILL.md"), []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	hashed, err := skillhash.FromDir(os.DirFS(dir))
	if err != nil {
		t.Fatalf("hash: %v", err)
	}

	newNode := func(src skills.Source) skills.Source {
		cache, err := skills.NewCache(t.TempDir(), 16<<20)
		if err != nil {
			t.Fatalf("NewCache: %v", err)
		}
		return skills.WithSharedStore(src, skills.StoreConfig{JS: js, Keys: km, Cache: cache})
	}
	down := &downSource{}
	freshNode := newNode(down)
	nodes := &nodeSource{}
	nodes.use(newNode(skills.NewDirSource(root)))

	var replays atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "after-skills" && replays.Add(1) == 1 {
			nodes.use(freshNode)
			return errTransient
		}
		return nil
	}))

	llmSrv, prompts := promptRecordingLiteLLM(t, func(int32) []string { return text("done") })
	w := appRunWorkflow(llmSrv, tools.NewRegistry())
	w.SkillSource = nodes
	settings := appLimitSettings("t1", "s1")
	in := appRunInput(settings, "run-skill-store-replay", time.Now().Unix())
	in.ThreadID = appauth.InternalThreadID(settings.Iss, settings.Thread)
	in.Skills = []authn.SkillRef{{Name: "guarded", Hash: hashed.Hash}}
	out := startAppLimitsRun(t, w, settings, in).finish(ctx, t, in.RunID)

	if replays.Load() < 2 {
		t.Fatalf("after-skills ran %d times, want a replay", replays.Load())
	}
	if out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final: the replay loaded the journaled skill from the store", out.StopReason)
	}
	if n := down.calls.Load(); n != 0 {
		t.Errorf("fresh node source fetches = %d, want 0", n)
	}
	got := prompts()
	if len(got) == 0 || !strings.Contains(got[0], "guarded") {
		t.Errorf("first prompt lacks the stored skill: %v", got)
	}
}

// TestSkillLoadBusyRetried (lead review of 99e23b7): a first skill load that
// finds the node's load memory budget full (skills.ErrLoadBusy) is transient
// and local. The step is retried instead of journaling a failed verdict, and
// the run ends final once a retry loads the skills.
func TestSkillLoadBusyRetried(t *testing.T) {
	if testing.Short() {
		t.Skip("run end-to-end test needs Docker for Restate")
	}
	var loads atomic.Int32
	t.Cleanup(agent.SetRunFailForTest(func(step string) error {
		if step == "skills" && loads.Add(1) == 1 {
			return fmt.Errorf("skills: fetch %q: %w", "guarded", skills.ErrLoadBusy)
		}
		return nil
	}))
	w := newCancelWorld(t, cancelWorldOpts{waitSecs: 10, signals: true})
	runID := w.start(w.newMJTI())
	if out := w.waitRunOutput(t, runID); out.StopReason != "final" {
		t.Fatalf("StopReason = %q, want final: a busy load is retried, not a failed verdict", out.StopReason)
	}
	if got := loads.Load(); got < 2 {
		t.Errorf("skill loads = %d, want the busy load retried", got)
	}
	if rec := w.runRecord(t, runID); rec.State != runrecord.StateFinished || rec.StopReason != "" {
		t.Errorf("run record = %q/%q, want finished with no stop reason", rec.State, rec.StopReason)
	}
}
