package node_test

import (
	"context"
	"encoding/json"
	"os/exec"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/laenenai/agent-runtime/internal/sandbox/node"
	"github.com/laenenai/agent-runtime/internal/sandbox/node/nodetest"
	"github.com/laenenai/agent-runtime/internal/sandbox/proto"
)

// testDockerImage is the tag the local Docker backend expects. The base image
// needs a prebuilt linux envd for the host's Docker architecture, so building it
// is not a plain `docker build images/base`; mustDocker's failure message carries
// the recipe.
const testDockerImage = "agent-sandbox-base:dev"

// TestDockerVMManagerSuite holds the Docker backend to the contract every
// sandbox backend must satisfy. Isolated is true: Docker gives the session its
// own network namespace, read-only root filesystem and user, so the
// no-usable-network and read-only-rootfs invariants apply.
func TestDockerVMManagerSuite(t *testing.T) {
	nodetest.RunVMManagerSuite(t, mustDocker, nodetest.Options{Isolated: true})
}

// TestDockerExecAndIsolation exercises the properties the design promises for
// the Docker backend: no usable network, a read-only root filesystem, a
// non-root user and the pinned data stack.
func TestDockerExecAndIsolation(t *testing.T) {
	vms := mustDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "dk1", Tenant: "t1", Image: "base", VCPU: 1, MemMiB: 1024})
	if err != nil {
		t.Fatalf("start session: %v", err)
	}
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if err := vm.Destroy(dctx); err != nil {
			t.Errorf("destroy session: %v", err)
		}
	})

	nodetest.AssertNoUsableNetwork(t, func(lang, code string) (string, string, proto.ExitInfo) {
		return dockerExecFull(t, vm, lang, code)
	})

	_, errs, exit := dockerExecFull(t, vm, "bash", "touch /usr/x")
	if exit.Code == 0 {
		t.Fatal("wrote to /usr on a root filesystem that must be read-only")
	}
	if !strings.Contains(errs, "Read-only file system") {
		t.Errorf("stderr = %q, want it to mention a read-only file system", errs)
	}

	out, exit := dockerExec(t, vm, "bash", "id -u")
	if exit.Code != 0 {
		t.Fatalf("id -u: exit = %+v, want code 0", exit)
	}
	if out != "1000\n" {
		t.Errorf("uid = %q, want %q", out, "1000\n")
	}

	out, exit = dockerExec(t, vm, "python", "import duckdb; print(duckdb.sql('select 42').fetchone()[0])")
	if exit.Code != 0 {
		t.Fatalf("duckdb: exit = %+v, want code 0", exit)
	}
	if out != "42\n" {
		t.Errorf("duckdb output = %q, want %q", out, "42\n")
	}
}

// TestDockerDestroyCleansUp proves Destroy removes the container and the
// session's workspace volume, so a later process does not inherit either.
func TestDockerDestroyCleansUp(t *testing.T) {
	vms := mustDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
	defer cancel()

	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "dk2", Tenant: "t1", Image: "base"})
	if err != nil {
		t.Fatalf("start session: %v", err)
	}
	if err := vm.Destroy(ctx); err != nil {
		t.Fatalf("destroy session: %v", err)
	}

	out, err := exec.CommandContext(ctx, "docker", "ps", "-a",
		"--filter", "label=agent-runtime.session=dk2", "-q").Output()
	if err != nil {
		t.Fatalf("list containers: %v", err)
	}
	if strings.TrimSpace(string(out)) != "" {
		t.Errorf("containers for dk2 remain after Destroy: %s", strings.TrimSpace(string(out)))
	}
	if err := exec.CommandContext(ctx, "docker", "volume", "inspect", "ws-dk2").Run(); err == nil {
		t.Error("volume ws-dk2 still exists after Destroy")
	}
}

// TestDockerContainerSettings proves the container carries every isolation
// setting the design requires. The conformance suite proves the behaviour; this
// test proves the flags, including the ones no ordinary command can observe
// (pids limit, dropped capabilities, no-new-privileges, named volume only).
func TestDockerContainerSettings(t *testing.T) {
	vms := mustDocker(t)
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	vm, err := vms.Start(ctx, node.VMSpec{SessionID: "dk3", Tenant: "t1", Image: "base", VCPU: 1, MemMiB: 1024})
	if err != nil {
		t.Fatalf("start session: %v", err)
	}
	t.Cleanup(func() {
		dctx, dcancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer dcancel()
		if err := vm.Destroy(dctx); err != nil {
			t.Errorf("destroy session: %v", err)
		}
	})

	out, err := exec.CommandContext(ctx, "docker", "inspect", "agent-runtime-dk3").Output()
	if err != nil {
		t.Fatalf("inspect container: %v", err)
	}
	var got []struct {
		Config struct {
			User       string            `json:"User"`
			Entrypoint []string          `json:"Entrypoint"`
			Cmd        []string          `json:"Cmd"`
			Labels     map[string]string `json:"Labels"`
		} `json:"Config"`
		HostConfig struct {
			NetworkMode    string            `json:"NetworkMode"`
			ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
			CapDrop        []string          `json:"CapDrop"`
			SecurityOpt    []string          `json:"SecurityOpt"`
			PidsLimit      int64             `json:"PidsLimit"`
			Memory         int64             `json:"Memory"`
			NanoCpus       int64             `json:"NanoCpus"`
			Tmpfs          map[string]string `json:"Tmpfs"`
		} `json:"HostConfig"`
		Mounts []struct {
			Type        string `json:"Type"`
			Name        string `json:"Name"`
			Destination string `json:"Destination"`
		} `json:"Mounts"`
	}
	if err := json.Unmarshal(out, &got); err != nil {
		t.Fatalf("decode inspect output: %v", err)
	}
	if len(got) != 1 {
		t.Fatalf("inspect returned %d containers, want 1", len(got))
	}
	c := got[0]

	if c.Config.User != "1000:1000" {
		t.Errorf("Config.User = %q, want %q", c.Config.User, "1000:1000")
	}
	if want := []string{"/usr/local/bin/envd"}; !slices.Equal(c.Config.Entrypoint, want) {
		t.Errorf("Entrypoint = %v, want %v", c.Config.Entrypoint, want)
	}
	if want := []string{"--unix", "/run/envd/envd.sock", "--root", "/workspace"}; !slices.Equal(c.Config.Cmd, want) {
		t.Errorf("Cmd = %v, want %v", c.Config.Cmd, want)
	}
	if c.Config.Labels["agent-runtime.session"] != "dk3" {
		t.Errorf("session label = %q, want %q", c.Config.Labels["agent-runtime.session"], "dk3")
	}
	if c.HostConfig.NetworkMode != "none" {
		t.Errorf("NetworkMode = %q, want %q", c.HostConfig.NetworkMode, "none")
	}
	if !c.HostConfig.ReadonlyRootfs {
		t.Error("ReadonlyRootfs = false, want true")
	}
	if want := []string{"ALL"}; !slices.Equal(c.HostConfig.CapDrop, want) {
		t.Errorf("CapDrop = %v, want %v", c.HostConfig.CapDrop, want)
	}
	if want := []string{"no-new-privileges"}; !slices.Equal(c.HostConfig.SecurityOpt, want) {
		t.Errorf("SecurityOpt = %v, want %v", c.HostConfig.SecurityOpt, want)
	}
	if c.HostConfig.PidsLimit != 256 {
		t.Errorf("PidsLimit = %d, want 256", c.HostConfig.PidsLimit)
	}
	if c.HostConfig.Memory != 1024<<20 {
		t.Errorf("Memory = %d, want %d", c.HostConfig.Memory, int64(1024)<<20)
	}
	if c.HostConfig.NanoCpus != 1_000_000_000 {
		t.Errorf("NanoCpus = %d, want %d", c.HostConfig.NanoCpus, int64(1_000_000_000))
	}
	if c.HostConfig.Tmpfs["/tmp"] != "size=256m" {
		t.Errorf("/tmp tmpfs = %q, want %q", c.HostConfig.Tmpfs["/tmp"], "size=256m")
	}
	if c.HostConfig.Tmpfs["/run/envd"] != "size=1m" {
		t.Errorf("/run/envd tmpfs = %q, want %q", c.HostConfig.Tmpfs["/run/envd"], "size=1m")
	}
	if len(c.Mounts) != 1 {
		t.Fatalf("Mounts = %+v, want exactly the workspace volume (no host bind mounts)", c.Mounts)
	}
	if c.Mounts[0].Type != "volume" || c.Mounts[0].Name != "ws-dk3" || c.Mounts[0].Destination != "/workspace" {
		t.Errorf("mount = %+v, want volume ws-dk3 at /workspace", c.Mounts[0])
	}
}

// TestDockerStartRejectsBadInput proves the session ID and image name are
// validated before either reaches a Docker argument. The session ID names a
// container, a label value and a volume; the image names what Docker runs.
func TestDockerStartRejectsBadInput(t *testing.T) {
	requireDocker(t)
	vms, err := node.NewDockerManager(node.DockerConfig{})
	if err != nil {
		t.Fatalf("NewDockerManager: %v", err)
	}

	cases := []struct {
		name   string
		spec   node.VMSpec
		reason string
	}{
		{"session climbs out", node.VMSpec{SessionID: "../escape", Image: "base"}, "session id"},
		{"session has slash", node.VMSpec{SessionID: "a/b", Image: "base"}, "session id"},
		{"session empty", node.VMSpec{SessionID: "", Image: "base"}, "session id"},
		{"image climbs out", node.VMSpec{SessionID: "ok", Image: "../escape"}, "image"},
		{"image absolute", node.VMSpec{SessionID: "ok", Image: "/etc/passwd"}, "image"},
		{"image has slash", node.VMSpec{SessionID: "ok", Image: "a/b"}, "image"},
		{"image looks like a flag", node.VMSpec{SessionID: "ok", Image: "--privileged"}, "image"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			_, err := vms.Start(ctx, tc.spec)
			if err == nil {
				t.Fatalf("Start(%+v) = nil error, want a validation error", tc.spec)
			}
			if !strings.Contains(err.Error(), tc.reason) {
				t.Errorf("error = %q, want it to mention %q", err, tc.reason)
			}
		})
	}
}

// requireDocker skips when the Docker CLI or daemon is unavailable. It never
// uses a build tag: mise test is the no-container inner loop.
func requireDocker(t *testing.T) {
	t.Helper()
	if testing.Short() {
		t.Skip("docker: skipped by -short")
	}
	if _, err := exec.LookPath("docker"); err != nil {
		t.Skipf("docker: docker CLI not found: %v", err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "info").CombinedOutput(); err != nil {
		t.Skipf("docker: daemon unavailable: %v: %s", err, strings.TrimSpace(string(out)))
	}
}

// mustDocker returns a Docker backend and fails the test when the base image it
// boots is missing. Building that image needs a prebuilt envd for the host's
// Docker architecture, so it cannot be a plain `docker build images/base`.
func mustDocker(t *testing.T) node.VMManager {
	t.Helper()
	requireDocker(t)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if out, err := exec.CommandContext(ctx, "docker", "image", "inspect", testDockerImage).CombinedOutput(); err != nil {
		t.Fatalf("docker: image %s is missing (%v: %s); build it from a temp context that holds a linux envd for this host's Docker architecture: "+
			`ctx=$(mktemp -d); CGO_ENABLED=0 GOOS=linux GOARCH=$(go env GOARCH) go build -o "$ctx/envd" ./cmd/envd; `+
			`cp images/base/requirements.txt images/base/envd-init "$ctx/"; `+
			`docker build -f images/base/Dockerfile --build-arg ENVD=envd -t %s "$ctx"`,
			testDockerImage, err, strings.TrimSpace(string(out)), testDockerImage)
	}

	vms, err := node.NewDockerManager(node.DockerConfig{})
	if err != nil {
		t.Fatalf("NewDockerManager: %v", err)
	}
	return vms
}

// dockerExec runs one exec call to completion and returns stdout and the exit
// status.
func dockerExec(t *testing.T, vm node.VM, lang, code string) (string, proto.ExitInfo) {
	t.Helper()
	out, _, exit := dockerExecFull(t, vm, lang, code)
	return out, exit
}

// dockerExecFull is dockerExec plus stderr, for subtests that assert on it.
func dockerExecFull(t *testing.T, vm node.VM, lang, code string) (string, string, proto.ExitInfo) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()

	var out, errs strings.Builder
	exit, err := vm.Envd().Exec(ctx, proto.ExecRequest{Lang: lang, Code: code}, func(f proto.OutputFrame) {
		switch f.Stream {
		case "stdout":
			out.WriteString(f.Data)
		case "stderr":
			errs.WriteString(f.Data)
		}
	})
	if err != nil {
		t.Fatalf("exec %s: %v", lang, err)
	}
	return out.String(), errs.String(), exit
}

// A container whose process cannot start is created by `docker run` before it
// fails. Start must remove it (and its volume): otherwise every retry for the
// same session fails on the container name, and the claim never succeeds.
func TestDockerFailedStartLeavesNothing(t *testing.T) {
	if testing.Short() {
		t.Skip("needs Docker")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	if err := exec.CommandContext(ctx, "docker", "image", "inspect", testDockerImage).Run(); err != nil {
		t.Skipf("needs %s (mise run image-docker)", testDockerImage)
	}
	broken := exec.CommandContext(ctx, "docker", "build", "-q", "-t", "agent-sandbox-broken:dev", "-")
	broken.Stdin = strings.NewReader("FROM " + testDockerImage + "\nUSER root\nRUN rm -rf /usr/local/bin/envd\n")
	if out, err := broken.CombinedOutput(); err != nil {
		t.Fatalf("build broken image: %v\n%s", err, out)
	}
	t.Cleanup(func() {
		_ = exec.CommandContext(context.Background(), "docker", "image", "rm", "-f", "agent-sandbox-broken:dev").Run()
	})

	vms, err := node.NewDockerManager(node.DockerConfig{})
	if err != nil {
		t.Fatal(err)
	}
	for attempt := 1; attempt <= 2; attempt++ {
		_, err := vms.Start(ctx, node.VMSpec{SessionID: "dkbroken", Tenant: "t1", Image: "broken", VCPU: 1, MemMiB: 256})
		if err == nil {
			t.Fatalf("attempt %d: Start succeeded with no envd in the image", attempt)
		}
		if strings.Contains(err.Error(), "already in use") {
			t.Fatalf("attempt %d: leftover container from the previous attempt: %v", attempt, err)
		}
	}
	out, _ := exec.CommandContext(ctx, "docker", "ps", "-aq", "--filter", "label=agent-runtime.session=dkbroken").Output()
	if strings.TrimSpace(string(out)) != "" {
		t.Errorf("container left behind: %s", out)
	}
	if exec.CommandContext(ctx, "docker", "volume", "inspect", "ws-dkbroken").Run() == nil {
		t.Error("volume ws-dkbroken left behind")
	}
}
