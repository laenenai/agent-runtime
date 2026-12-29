package main

import (
	"os"
	"path"
	"strings"
	"testing"
)

// script is one shell script to audit, written in order.
type script struct {
	name    string
	content string
}

// scriptTree writes scripts into a per-test temporary root and returns their
// paths in order.
func scriptTree(t *testing.T, scripts ...script) []string {
	t.Helper()
	root := t.TempDir()
	paths := make([]string, 0, len(scripts))
	for _, s := range scripts {
		p := path.Join(root, s.name)
		if err := os.WriteFile(p, []byte(s.content), 0o600); err != nil {
			t.Fatal(err)
		}
		paths = append(paths, p)
	}
	return paths
}

// conformingScript carries every shape the real lab scripts use and must
// produce no violation: array declarations, the tool probe loop, lab_run
// wrappers, built-in timeout flags, joined continuations and comments.
const conformingScript = `set -euo pipefail
kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
buildx=(env KUBECONFIG="$KUBECONFIG" docker buildx build --builder pn55-lab --platform linux/amd64)
for tool in docker curl tar jq sha256sum kubectl; do
  command -v "$tool" >/dev/null 2>&1 || exit 1
done
lab_run 60s "${kube[@]}" apply -f deploy/k8s/sandboxd/namespace.yaml
lab_run 60s "${kube[@]}" -n sandboxd-lab get deployment pn55-lab0 -o json
lab_run 30s "${buildx[@]}" --target artifacts --output "type=local,dest=$context"
lab_run 2m env KUBECONFIG="$KUBECONFIG" docker buildx create \
  --name pn55-lab \
  --driver kubernetes
kubectl version --request-timeout=20s
kubectl wait --for=condition=complete job/sandboxd-lab-driver --timeout=120s
lab_run 60s docker login zot.example -u admin --password-stdin < "$password_file"
# a comment mentioning docker and kubectl is never a command
openssl genrsa -out "$secret_work/ca.key" 2048
echo done
`

func TestCommandBoundsAcceptsConformingScript(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t, script{name: "lab-example.sh", content: conformingScript})
	if err := checkCommandBounds(paths); err != nil {
		t.Fatalf("checkCommandBounds on the conforming script = %v, want nil", err)
	}
}

// TestCommandBoundsKeepsTheExemptions locks the three prefixes that must not
// be flagged: the kube and buildx array declarations run nothing, and the
// tool probe is a loop header over plain names. Dropping any exemption makes
// the real lab scripts fail this test.
func TestCommandBoundsKeepsTheExemptions(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t, script{name: "lab-exempt.sh", content: `kube=(kubectl --kubeconfig "$KUBECONFIG" --request-timeout=20s)
buildx=(env KUBECONFIG="$KUBECONFIG" docker buildx build --builder pn55-lab --platform linux/amd64)
for tool in docker curl tar jq sha256sum kubectl; do
  command -v "$tool" >/dev/null 2>&1 || exit 1
done
`})
	if err := checkCommandBounds(paths); err != nil {
		t.Fatalf("checkCommandBounds on the exempt shapes = %v, want nil", err)
	}
}

// TestCommandBoundsMatchesWholeToolWords locks the word boundaries: a tool
// name embedded in another word is not that tool.
func TestCommandBoundsMatchesWholeToolWords(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t, script{name: "lab-words.sh", content: "dockerbuildx inspect pn55-lab\nmykubectl get pods\n"})
	if err := checkCommandBounds(paths); err != nil {
		t.Fatalf("checkCommandBounds on embedded tool words = %v, want nil", err)
	}
}

// TestCommandBoundsFailsOnEveryMutation drives one broken step per invariant.
// Each subtest asserts the violation line only its check emits, so removing
// that check from commands.go turns exactly that subtest red.
func TestCommandBoundsFailsOnEveryMutation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		content string
		want    []string
	}{
		{
			name:    "docker step without a bound",
			content: "docker push zot.example/agent-runtime/sandboxd:lab-l0\n",
			want:    []string{"unbounded or partially bounded command: docker push zot.example/agent-runtime/sandboxd:lab-l0"},
		},
		{
			name:    "kubectl step without a bound",
			content: "kubectl get pods\n",
			want:    []string{"unbounded or partially bounded command: kubectl get pods"},
		},
		{
			name: "unexpanded kube vector without a bound",
			content: `"${kube[@]}" apply -f x.yaml
`,
			want: []string{`unbounded or partially bounded command: "${kube[@]}" apply -f x.yaml`},
		},
		{
			name: "pipeline with one unbounded segment",
			content: `lab_run 30s "${kube[@]}" create -f x --dry-run=client -o yaml | kubectl apply -f -
`,
			want: []string{"unbounded or partially bounded command: kubectl apply -f -"},
		},
		{
			name:    "both branches of a conditional unbounded",
			content: "kubectl get nodes || echo down\n",
			want:    []string{"unbounded or partially bounded command: kubectl get nodes"},
		},
		{
			name:    "both halves of a conjunction unbounded",
			content: "docker pull x && docker tag x y\n",
			want: []string{
				"unbounded or partially bounded command: docker pull x",
				"unbounded or partially bounded command: docker tag x y",
			},
		},
		{
			name:    "semicolon-separated steps unbounded",
			content: "kubectl get pods; kubectl describe pod x\n",
			want: []string{
				"unbounded or partially bounded command: kubectl get pods",
				"unbounded or partially bounded command: kubectl describe pod x",
			},
		},
		{
			name: "continuation joined without a bound, reported at its last line",
			content: `env KUBECONFIG="$KUBECONFIG" docker buildx create \
  --name pn55-lab \
  --driver kubernetes
`,
			want: []string{`:3: unbounded or partially bounded command: env KUBECONFIG="$KUBECONFIG" docker buildx create`},
		},
		{
			name: "comment inside a continuation ends the command there",
			content: `docker buildx build \
  # explain
  --push
`,
			want: []string{":2: unbounded or partially bounded command: docker buildx build  # explain"},
		},
		{
			name:    "file ends mid-continuation",
			content: "kubectl get pods \\",
			want:    []string{":1: unbounded or partially bounded command: kubectl get pods"},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			paths := scriptTree(t, script{name: "lab-broken.sh", content: tc.content})
			err := checkCommandBounds(paths)
			if err == nil {
				t.Fatalf("checkCommandBounds passed the %q mutation, want a violation", tc.name)
			}
			for _, want := range tc.want {
				if !strings.Contains(err.Error(), want) {
					t.Fatalf("checkCommandBounds = %q, want a violation containing %q", err.Error(), want)
				}
			}
		})
	}
}

// TestCommandBoundsFailsAcrossFiles proves one audit reports every script it
// was given, each at its own path and line.
func TestCommandBoundsFailsAcrossFiles(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t,
		script{name: "lab-a.sh", content: "docker push a\n"},
		script{name: "lab-b.sh", content: "echo start\nkubectl get pods\n"},
	)
	err := checkCommandBounds(paths)
	if err == nil {
		t.Fatal("checkCommandBounds returned nil, want violations from both files")
	}
	for _, want := range []string{"lab-a.sh:1:", "lab-b.sh:2:"} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("checkCommandBounds = %q, want a violation containing %q", err.Error(), want)
		}
	}
}

func TestCommandBoundsAcceptsEmptyAndCommentOnlyScripts(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t,
		script{name: "empty.sh", content: ""},
		script{name: "comments.sh", content: "# docker and kubectl, in prose only\n"},
	)
	if err := checkCommandBounds(paths); err != nil {
		t.Fatalf("checkCommandBounds on empty and comment-only scripts = %v, want nil", err)
	}
}

func TestCommandBoundsHardErrorOnMissingScript(t *testing.T) {
	t.Parallel()
	missing := path.Join(t.TempDir(), "absent.sh")
	err := checkCommandBounds([]string{missing})
	if err == nil || !strings.Contains(err.Error(), "absent.sh") {
		t.Fatalf("checkCommandBounds on a missing script = %v, want a read error naming it", err)
	}
}

func TestApphostScriptsRequireScopedDeployerKubeconfig(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t, script{name: "lab-apphost-deploy.sh", content: `KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/kubeconfig}"
`})
	err := checkCommandBounds(paths)
	if err == nil || !strings.Contains(err.Error(), "scoped apphost-deployer kubeconfig") {
		t.Fatalf("checkCommandBounds accepted the unscoped apphost default = %v", err)
	}
}

func TestApphostScriptsRefuseHomelabSecretMutations(t *testing.T) {
	t.Parallel()
	constKubeconfig := "KUBECONFIG=\"${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}\"\n"
	for _, tc := range []struct {
		name    string
		command string
	}{
		{name: "kubectl patch", command: `lab_run 30s kubectl -n apphost-lab patch secret apphost-lab-s3 --type merge -p '{}'`},
		{name: "helper create", command: "create_secret apphost-lab-pg"},
		{name: "kubectl delete", command: "lab_run 30s kubectl -n apphost-lab delete secret apphost-hdm-tls"},
		{name: "kubectl create", command: "lab_run 30s kubectl -n apphost-lab create secret generic openobserve-otlp"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			paths := scriptTree(t, script{name: "lab-apphost-mutation.sh", content: constKubeconfig + tc.command + "\n"})
			err := checkCommandBounds(paths)
			if err == nil || !strings.Contains(err.Error(), "homelab-owned Secret") {
				t.Fatalf("checkCommandBounds accepted %q = %v", tc.command, err)
			}
		})
	}
}

func TestApphostScriptsAllowHomelabSecretExistenceChecks(t *testing.T) {
	t.Parallel()
	paths := scriptTree(t, script{name: "lab-apphost-deploy.sh", content: `KUBECONFIG="${KUBECONFIG:-$HOME/.talos/pn55/apphost-deployer.kubeconfig}"
require_existing_secrets apphost-lab-pg apphost-lab-s3 openobserve-otlp apphost-hdm-tls
`})
	if err := checkCommandBounds(paths); err != nil {
		t.Fatalf("checkCommandBounds refused existence-only checks = %v", err)
	}
}

func TestLogicalLines(t *testing.T) {
	t.Parallel()
	lines := logicalLines("# comment\nlab_run 30s docker build \\\n  --push\necho done\n")
	want := []logicalLine{
		{number: 3, command: "lab_run 30s docker build  --push"},
		{number: 4, command: "echo done"},
	}
	if len(lines) != len(want) {
		t.Fatalf("logicalLines = %+v, want %+v", lines, want)
	}
	for i, line := range lines {
		if line != want[i] {
			t.Fatalf("logicalLines[%d] = %+v, want %+v", i, line, want[i])
		}
	}
}
