package main

import (
	"os"
	"path"
	"strings"
	"testing"
)

// goldenRendered mirrors the shape kustomize produces for the real lab
// manifests, trimmed to the parts the audit reads: the Namespace, one
// namespaced object without a pod spec, and one DaemonSet whose init
// container carries the full required security context.
const goldenRendered = `apiVersion: v1
kind: Namespace
metadata:
  name: sandboxd-lab
---
apiVersion: v1
kind: Service
metadata:
  name: nats
  namespace: sandboxd-lab
spec:
  clusterIP: None
---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: sandboxd
  namespace: sandboxd-lab
spec:
  template:
    spec:
      initContainers:
        - name: guest-images
          image: zot.home.laenen.ai/agent-runtime/sandboxd-images@sha256:1111111111111111111111111111111111111111111111111111111111111111
          securityContext:
            privileged: false
            runAsUser: 0
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
            readOnlyRootFilesystem: true
      containers:
        - name: sandboxd
          image: zot.home.laenen.ai/agent-runtime/sandboxd@sha256:2222222222222222222222222222222222222222222222222222222222222222
        - name: heartbeat-readiness
          image: zot.home.laenen.ai/agent-runtime/sandboxd@sha256:2222222222222222222222222222222222222222222222222222222222222222
`

// goldenRaw holds the committed raw manifests the rendered stream stands for.
var goldenRaw = map[string]string{
	"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: sandboxd-lab
resources:
  - namespace.yaml
  - service.yaml
`,
	"namespace.yaml": `apiVersion: v1
kind: Namespace
metadata:
  name: sandboxd-lab
`,
	"service.yaml": `apiVersion: v1
kind: Service
metadata:
  name: nats
  namespace: sandboxd-lab
spec:
  clusterIP: None
`,
}

// manifestTree writes a rendered stream and a manifest directory into a
// per-test temporary root and returns their paths.
func manifestTree(t *testing.T, rendered string, raw map[string]string) (string, string) {
	t.Helper()
	root := t.TempDir()
	renderedPath := path.Join(root, "rendered.yaml")
	if err := os.WriteFile(renderedPath, []byte(rendered), 0o600); err != nil {
		t.Fatal(err)
	}
	manifestDir := path.Join(root, "manifests")
	if err := os.MkdirAll(manifestDir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, content := range raw {
		if err := os.WriteFile(path.Join(manifestDir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return renderedPath, manifestDir
}

// rawTree layers per-check overrides onto goldenRaw.
func rawTree(overrides map[string]string) map[string]string {
	raw := make(map[string]string, len(goldenRaw)+len(overrides))
	for name, content := range goldenRaw {
		raw[name] = content
	}
	for name, content := range overrides {
		raw[name] = content
	}
	return raw
}

// mutate applies one exact replacement to goldenRendered.
func mutate(from, to string) string {
	return strings.Replace(goldenRendered, from, to, 1)
}

func TestManifestGuardAcceptsConformingTree(t *testing.T) {
	t.Parallel()
	renderedPath, manifestDir := manifestTree(t, goldenRendered, goldenRaw)
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest on the conforming tree = %v, want nil", err)
	}
}

func TestManifestGuardAcceptsRunAsNonRootAlternative(t *testing.T) {
	t.Parallel()
	// The uid alternative and the runAsNonRoot alternative each satisfy the
	// hostPath uid check on their own.
	rendered := mutate("            runAsUser: 0\n", "            runAsNonRoot: true\n")
	renderedPath, manifestDir := manifestTree(t, rendered, goldenRaw)
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest with runAsNonRoot instead of the uid = %v, want nil", err)
	}
}

// TestManifestGuardFailsOnEveryMutation drives one broken tree per invariant.
// Each subtest asserts the violation line only its check emits, so removing
// that check from manifest.go turns exactly that subtest red.
func TestManifestGuardFailsOnEveryMutation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rendered string
		raw      map[string]string
		want     string
	}{
		{
			name:     "privileged init container",
			rendered: mutate("privileged: false", "privileged: true"),
			want:     "DaemonSet/sandboxd initContainer/guest-images is privileged",
		},
		{
			name:     "no runAsNonRoot and no hostPath uid",
			rendered: mutate("            runAsUser: 0\n", ""),
			want:     "DaemonSet/sandboxd initContainer/guest-images needs runAsNonRoot or the exact hostPath uid",
		},
		{
			name:     "privilege escalation allowed",
			rendered: mutate("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true"),
			want:     "DaemonSet/sandboxd initContainer/guest-images allows privilege escalation",
		},
		{
			name:     "capabilities drop is not ALL",
			rendered: mutate(`drop: ["ALL"]`, `drop: ["NET_ADMIN"]`),
			want:     "DaemonSet/sandboxd initContainer/guest-images does not drop ALL capabilities",
		},
		{
			name:     "capabilities added",
			rendered: mutate(`drop: ["ALL"]`, "drop: [\"ALL\"]\n              add: [\"NET_RAW\"]"),
			want:     "DaemonSet/sandboxd initContainer/guest-images adds capabilities to a file-copy step",
		},
		{
			name:     "capabilities added as a scalar",
			rendered: mutate(`drop: ["ALL"]`, "drop: [\"ALL\"]\n              add: NET_RAW"),
			want:     "DaemonSet/sandboxd initContainer/guest-images adds capabilities to a file-copy step",
		},
		{
			name:     "writable root filesystem",
			rendered: mutate("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false"),
			want:     "DaemonSet/sandboxd initContainer/guest-images root filesystem is writable",
		},
		{
			name:     "init container image not digest-pinned",
			rendered: mutate("zot.home.laenen.ai/agent-runtime/sandboxd-images@sha256:1111111111111111111111111111111111111111111111111111111111111111", "zot.home.laenen.ai/agent-runtime/sandboxd-images:latest"),
			want:     `initContainers/guest-images image is not digest-pinned: "zot.home.laenen.ai/agent-runtime/sandboxd-images:latest"`,
		},
		{
			name:     "container image not digest-pinned",
			rendered: mutate("zot.home.laenen.ai/agent-runtime/sandboxd@sha256:2222222222222222222222222222222222222222222222222222222222222222", "zot.home.laenen.ai/agent-runtime/sandboxd:latest"),
			want:     `containers/sandboxd image is not digest-pinned: "zot.home.laenen.ai/agent-runtime/sandboxd:latest"`,
		},
		{
			name:     "namespace object renamed",
			rendered: mutate("kind: Namespace\nmetadata:\n  name: sandboxd-lab\n", "kind: Namespace\nmetadata:\n  name: sandboxd-lab-x\n"),
			want:     "rendered: Namespace/sandboxd-lab-x must name sandboxd-lab",
		},
		{
			name:     "unapproved cluster-scoped kind",
			rendered: mutate("kind: Service", "kind: ClusterRole"),
			want:     "rendered: ClusterRole/nats is not an approved namespaced object",
		},
		{
			name:     "rendered namespace wrong",
			rendered: mutate("namespace: sandboxd-lab\nspec:", "namespace: sandboxd-lab-x\nspec:"),
			want:     `rendered: Service/nats has namespace "sandboxd-lab-x", want sandboxd-lab in the raw and rendered forms`,
		},
		{
			name:     "rendered namespace deleted",
			rendered: mutate("namespace: sandboxd-lab\nspec:", "spec:"),
			want:     "rendered: Service/nats has namespace nil, want sandboxd-lab in the raw and rendered forms",
		},
		{
			name: "raw namespace deleted",
			raw: rawTree(map[string]string{
				"service.yaml": `apiVersion: v1
kind: Service
metadata:
  name: nats
spec:
  clusterIP: None
`,
			}),
			want: "service.yaml: Service/nats has namespace nil, want sandboxd-lab in the raw and rendered forms",
		},
		{
			name: "raw namespace wrong",
			raw: rawTree(map[string]string{
				"service.yaml": `apiVersion: v1
kind: Service
metadata:
  name: nats
  namespace: elsewhere
spec:
  clusterIP: None
`,
			}),
			want: `service.yaml: Service/nats has namespace "elsewhere", want sandboxd-lab in the raw and rendered forms`,
		},
		{
			name: "kustomization resource is not a raw YAML file",
			raw: rawTree(map[string]string{
				"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: sandboxd-lab
resources:
  - namespace.yaml
  - service.yaml
  - missing.yaml
`,
			}),
			want: "kustomization resource missing.yaml is not a raw YAML file",
		},
		{
			name: "kustomization resource traverses out of the directory",
			raw: rawTree(map[string]string{
				"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: sandboxd-lab
resources:
  - namespace.yaml
  - service.yaml
  - ../escape.yaml
`,
			}),
			want: "kustomization resource ../escape.yaml is not a raw YAML file",
		},
		{
			name: "kustomization resource is absolute",
			raw: rawTree(map[string]string{
				"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: sandboxd-lab
resources:
  - namespace.yaml
  - service.yaml
  - /etc/passwd
`,
			}),
			want: "kustomization resource /etc/passwd is not a raw YAML file",
		},
		{
			name: "kustomization resource is not a string",
			raw: rawTree(map[string]string{
				"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: sandboxd-lab
resources:
  - namespace.yaml
  - service.yaml
  - 42
`,
			}),
			want: "kustomization resource 42 is not a raw YAML file",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rendered := tc.rendered
			if rendered == "" {
				rendered = goldenRendered
			}
			raw := tc.raw
			if raw == nil {
				raw = goldenRaw
			}
			renderedPath, manifestDir := manifestTree(t, rendered, raw)
			err := checkManifest(renderedPath, manifestDir)
			if err == nil {
				t.Fatalf("checkManifest passed the %q mutation, want a violation", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkManifest = %q, want a violation containing %q", err.Error(), tc.want)
			}
		})
	}
}

// TestManifestGuardReportsHardInputErrors keeps the audit from inventing
// violations when an input is unreadable or malformed: that is a hard error,
// reported with the file it happened in.
func TestManifestGuardReportsHardInputErrors(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rendered string
		raw      map[string]string
		absent   string
		want     string
	}{
		{
			name:   "rendered stream missing",
			absent: "rendered.yaml",
			want:   "rendered.yaml",
		},
		{
			name: "kustomization missing",
			raw: map[string]string{
				"namespace.yaml": goldenRaw["namespace.yaml"],
				"service.yaml":   goldenRaw["service.yaml"],
			},
			want: "kustomization.yaml",
		},
		{
			name:     "rendered stream is not YAML",
			rendered: "{",
			want:     "parse",
		},
		{
			name: "kustomization is not a mapping",
			raw: map[string]string{
				"kustomization.yaml": "- just\n- a list\n",
				"namespace.yaml":     goldenRaw["namespace.yaml"],
				"service.yaml":       goldenRaw["service.yaml"],
			},
			want: "not a mapping",
		},
		{
			name: "kustomization resources is not a list",
			raw: map[string]string{
				"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nresources: namespace.yaml\n",
			},
			want: "resources is not a list",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rendered := tc.rendered
			if rendered == "" {
				rendered = goldenRendered
			}
			raw := tc.raw
			if raw == nil {
				raw = goldenRaw
			}
			renderedPath, manifestDir := manifestTree(t, rendered, raw)
			if tc.absent != "" {
				if err := os.Remove(renderedPath); err != nil {
					t.Fatal(err)
				}
			}
			err := checkManifest(renderedPath, manifestDir)
			if err == nil {
				t.Fatalf("checkManifest on %q returned nil, want a hard error", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkManifest = %q, want a hard error containing %q", err.Error(), tc.want)
			}
		})
	}
}
