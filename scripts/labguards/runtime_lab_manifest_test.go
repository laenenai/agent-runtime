package main

import (
	"strings"
	"testing"
)

// runtimeLabRendered mirrors the shape kustomize produces for the runtime lab
// manifests after a build: every image digest-pinned, the three
// ServiceAccounts, the Restate StatefulSet, the runtime and apigw Deployments
// with their OpenBao logins and projected, expiring tokens, the toolsd
// Deployment, one config Job, and the apigw LoadBalancer Service with the
// Cilium LB-IPAM address claim the kustomize patch adds. It exercises every
// audit the agent-runtime-lab policy adds, including the required Deployment
// inventory: exactly runtime, apigw and toolsd.
const runtimeLabRendered = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: runtime
  namespace: agent-runtime-lab
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: toolgw
  namespace: agent-runtime-lab
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: apigw
  namespace: agent-runtime-lab
---
apiVersion: v1
kind: Service
metadata:
  name: restate
  namespace: agent-runtime-lab
spec:
  clusterIP: None
---
apiVersion: v1
kind: Service
metadata:
  name: apigw
  namespace: agent-runtime-lab
  annotations:
    lbipam.cilium.io/ips: "192.168.10.253"
spec:
  type: LoadBalancer
---
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: restate
  namespace: agent-runtime-lab
spec:
  serviceName: restate
  template:
    spec:
      containers:
        - name: restate
          image: zot.home.laenen.ai/agent-runtime/restate:1.8.1@sha256:3333333333333333333333333333333333333333333333333333333333333333
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: runtime
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      serviceAccountName: runtime
      initContainers:
        - name: stage-keys
          image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0@sha256:4444444444444444444444444444444444444444444444444444444444444444
          securityContext:
            runAsNonRoot: true
            allowPrivilegeEscalation: false
            capabilities:
              drop: ["ALL"]
            readOnlyRootFilesystem: true
      containers:
        - name: runtime
          image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0@sha256:4444444444444444444444444444444444444444444444444444444444444444
          env:
            - name: INPUT_AGE_IDENTITY_FILE
              value: /etc/agent-runtime/keys/input-age-identity.key
            - name: NATS_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: nats-accounts
                  key: NATS_RUNTIME_PASSWORD
            - name: RESTATE_IDENTITY_PUBLIC_KEY
              valueFrom:
                secretKeyRef:
                  name: restate-identity-public
                  key: publickey
            - name: OPENBAO_ADDR
              value: https://192.168.10.243:8200
            - name: OPENBAO_AUTH
              value: kubernetes
            - name: OPENBAO_K8S_MOUNT
              value: kubernetes-pn55
            - name: OPENBAO_K8S_ROLE
              value: ar-runtime
            - name: OPENBAO_CACERT
              value: /etc/agent-runtime/openbao/ca.crt
            - name: OPENBAO_TRANSIT_MOUNT
              value: ar-transit
          envFrom:
            - secretRef:
                name: litellm-config
            - secretRef:
                name: openobserve-otlp
              optional: true
          volumeMounts:
            - name: openbao-ca
              mountPath: /etc/agent-runtime/openbao
      volumes:
        - name: openbao-ca
          configMap:
            name: openbao-ca
        - name: caller-keys
          secret:
            secretName: caller-keys-runtime
        - name: age-key
          secret:
            secretName: input-age-identity
        - name: openbao-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  expirationSeconds: 3600
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: apigw
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      serviceAccountName: apigw
      containers:
        - name: apigw
          image: zot.home.laenen.ai/agent-runtime/apigw:lab-r0@sha256:6666666666666666666666666666666666666666666666666666666666666666
          env:
            - name: INPUT_AGE_IDENTITY_FILE
              value: /etc/agent-runtime/keys/input-age-identity.key
            - name: OPENBAO_ADDR
              value: https://192.168.10.243:8200
            - name: OPENBAO_AUTH
              value: kubernetes
            - name: OPENBAO_K8S_MOUNT
              value: kubernetes-pn55
            - name: OPENBAO_K8S_ROLE
              value: ar-apigw
            - name: OPENBAO_CACERT
              value: /etc/agent-runtime/openbao/ca.crt
            - name: OPENBAO_TRANSIT_MOUNT
              value: ar-transit
      volumes:
        - name: age-key
          secret:
            secretName: input-age-identity
        - name: openbao-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  expirationSeconds: 3600
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: toolsd
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      containers:
        - name: toolsd
          image: zot.home.laenen.ai/agent-runtime/toolsd:lab-r0@sha256:7777777777777777777777777777777777777777777777777777777777777777
---
apiVersion: batch/v1
kind: Job
metadata:
  name: apply-issuers
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      containers:
        - name: apply
          image: zot.home.laenen.ai/agent-runtime/lab-ops:lab-r0@sha256:5555555555555555555555555555555555555555555555555555555555555555
          env:
            - name: KEYS_NATS_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: nats-accounts
                  key: NATS_ARTCTL_KEYS_PASSWORD
`

// runtimeLabRaw holds the committed raw manifests the rendered stream stands
// for. The kustomization names the namespace the policy is keyed by.
var runtimeLabRaw = map[string]string{
	"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: agent-runtime-lab
resources:
  - serviceaccounts.yaml
  - runtime-deployment.yaml
  - apigw-deployment.yaml
  - toolsd-deployment.yaml
  - apply-issuers-job.yaml
`,
	"serviceaccounts.yaml": `apiVersion: v1
kind: ServiceAccount
metadata:
  name: runtime
  namespace: agent-runtime-lab
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: toolgw
  namespace: agent-runtime-lab
---
apiVersion: v1
kind: ServiceAccount
metadata:
  name: apigw
  namespace: agent-runtime-lab
`,
	"runtime-deployment.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: runtime
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      serviceAccountName: runtime
      containers:
        - name: runtime
          image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0
          env:
            - name: INPUT_AGE_IDENTITY_FILE
              value: /etc/agent-runtime/keys/input-age-identity.key
            - name: OPENBAO_ADDR
              value: https://192.168.10.243:8200
            - name: OPENBAO_AUTH
              value: kubernetes
            - name: OPENBAO_K8S_MOUNT
              value: kubernetes-pn55
            - name: OPENBAO_K8S_ROLE
              value: ar-runtime
            - name: OPENBAO_CACERT
              value: /etc/agent-runtime/openbao/ca.crt
            - name: OPENBAO_TRANSIT_MOUNT
              value: ar-transit
            - name: NATS_PASSWORD
              valueFrom:
                secretKeyRef:
                  name: nats-accounts
                  key: NATS_RUNTIME_PASSWORD
      volumes:
        - name: age-key
          secret:
            secretName: input-age-identity
        - name: openbao-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  expirationSeconds: 3600
`,
	// The raw apigw file ships only the Service's raw half: the address
	// claim arrives at render time through the kustomize patch, which is
	// not a raw resource the audit reads.
	"apigw-deployment.yaml": `apiVersion: v1
kind: Service
metadata:
  name: apigw
  namespace: agent-runtime-lab
spec:
  type: LoadBalancer
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: apigw
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      serviceAccountName: apigw
      containers:
        - name: apigw
          image: zot.home.laenen.ai/agent-runtime/apigw:lab-r0
          env:
            - name: INPUT_AGE_IDENTITY_FILE
              value: /etc/agent-runtime/keys/input-age-identity.key
            - name: OPENBAO_ADDR
              value: https://192.168.10.243:8200
            - name: OPENBAO_AUTH
              value: kubernetes
            - name: OPENBAO_K8S_MOUNT
              value: kubernetes-pn55
            - name: OPENBAO_K8S_ROLE
              value: ar-apigw
            - name: OPENBAO_CACERT
              value: /etc/agent-runtime/openbao/ca.crt
            - name: OPENBAO_TRANSIT_MOUNT
              value: ar-transit
      volumes:
        - name: age-key
          secret:
            secretName: input-age-identity
        - name: openbao-token
          projected:
            sources:
              - serviceAccountToken:
                  path: token
                  expirationSeconds: 3600
`,
	"toolsd-deployment.yaml": `apiVersion: apps/v1
kind: Deployment
metadata:
  name: toolsd
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      containers:
        - name: toolsd
          image: zot.home.laenen.ai/agent-runtime/toolsd:lab-r0
`,
	"apply-issuers-job.yaml": `apiVersion: batch/v1
kind: Job
metadata:
  name: apply-issuers
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      containers:
        - name: apply
          image: zot.home.laenen.ai/agent-runtime/lab-ops:lab-r0
          envFrom:
            - secretRef:
                name: litellm-config
`,
}

// runtimeLabTree layers overrides onto the runtime-lab raw fixtures.
func runtimeLabTree(overrides map[string]string) map[string]string {
	raw := make(map[string]string, len(runtimeLabRaw)+len(overrides))
	for name, content := range runtimeLabRaw {
		raw[name] = content
	}
	for name, content := range overrides {
		raw[name] = content
	}
	return raw
}

// mutateRuntimeLab applies one exact replacement to runtimeLabRendered.
func mutateRuntimeLab(from, to string) string {
	return strings.Replace(runtimeLabRendered, from, to, 1)
}

// TestRuntimeLabGuardAcceptsConformingTree: a fully pinned, fully referenced
// runtime-lab tree with no Namespace object passes every audit.
func TestRuntimeLabGuardAcceptsConformingTree(t *testing.T) {
	t.Parallel()
	renderedPath, manifestDir := manifestTree(t, runtimeLabRendered, runtimeLabRaw)
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest on the conforming runtime-lab tree = %v, want nil", err)
	}
}

// TestRuntimeLabGuardAcceptsUnbuiltPlaceholders: before a build, the rendered
// stream carries the kustomization's placeholder digests. That is refused as
// an undigested image (exactly one class of violation) and by nothing else.
func TestRuntimeLabGuardAcceptsUnbuiltPlaceholders(t *testing.T) {
	t.Parallel()
	rendered := strings.ReplaceAll(runtimeLabRendered,
		"@sha256:4444444444444444444444444444444444444444444444444444444444444444", "@sha256:build-first")
	renderedPath, manifestDir := manifestTree(t, rendered, runtimeLabRaw)
	err := checkManifest(renderedPath, manifestDir)
	if err == nil {
		t.Fatal("checkManifest on the unbuilt placeholder tree returned nil, want the digest-pin violations")
	}
	for _, line := range strings.Split(err.Error(), "\n") {
		if !strings.Contains(line, "image is not digest-pinned") {
			t.Fatalf("checkManifest reported a violation beyond the placeholder digests: %s", line)
		}
	}
	if !strings.Contains(err.Error(), "image is not digest-pinned") {
		t.Fatalf("checkManifest = %q, want the digest-pin violations", err.Error())
	}
}

// TestRuntimeLabGuardFailsOnEveryMutation drives one broken tree per new
// invariant. Each subtest asserts the violation line only its check emits,
// so removing that check from manifest.go turns exactly that subtest red.
func TestRuntimeLabGuardFailsOnEveryMutation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rendered string
		raw      map[string]string
		want     string
	}{
		{
			name: "namespace object shipped in the rendered stream",
			rendered: mutateRuntimeLab(
				"apiVersion: v1\nkind: ServiceAccount",
				"apiVersion: v1\nkind: Namespace\nmetadata:\n  name: agent-runtime-lab\n---\napiVersion: v1\nkind: ServiceAccount"),
			want: "rendered: Namespace/agent-runtime-lab must not be shipped: the agent-runtime-lab namespace is owned by the homelab",
		},
		{
			name: "namespace object shipped as a raw manifest",
			raw: runtimeLabTree(map[string]string{
				"namespace.yaml": "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: agent-runtime-lab\n",
				"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: agent-runtime-lab
resources:
  - namespace.yaml
  - serviceaccounts.yaml
  - runtime-deployment.yaml
  - apply-issuers-job.yaml
`,
			}),
			want: "namespace.yaml: Namespace/agent-runtime-lab must not be shipped: the agent-runtime-lab namespace is owned by the homelab",
		},
		{
			name: "kustomization names a namespace outside the allow-list",
			raw: runtimeLabTree(map[string]string{
				"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: default\nresources:\n  - serviceaccounts.yaml\n",
			}),
			want: `names a namespace that is not on the lab namespace allow-list`,
		},
		{
			name:     "raw object in a foreign namespace",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"serviceaccounts.yaml": "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: runtime\n  namespace: sandboxd-lab\n",
			}),
			want: `serviceaccounts.yaml: ServiceAccount/runtime has a namespace other than agent-runtime-lab, which the raw and rendered forms must both pin`,
		},
		{
			name:     "secret reference outside the allow-list",
			rendered: mutateRuntimeLab("name: nats-accounts\n                  key: NATS_RUNTIME_PASSWORD", "name: nats-tls\n                  key: ca.pem"),
			want:     `Deployment/runtime container/runtime env/NATS_PASSWORD references a Secret that is not on the agent-runtime-lab reference allow-list`,
		},
		{
			name:     "homelab credential Secret referenced as a volume",
			rendered: mutateRuntimeLab("secretName: caller-keys-runtime", "secretName: openobserve-otlp"),
			want:     `Deployment/runtime volume/caller-keys references an env-only Secret as a volume; the agent-runtime-lab policy allows it only as an env reference`,
		},
		{
			name:     "secret reference from the other lab's inventory",
			rendered: mutateRuntimeLab("secretName: caller-keys-runtime", "secretName: nats-jetstream"),
			want:     `Deployment/runtime volume/caller-keys references a Secret that is not on the agent-runtime-lab reference allow-list`,
		},
		{
			name:     "configMap reference outside the allow-list",
			rendered: mutateRuntimeLab("          configMap:\n            name: openbao-ca", "          configMap:\n            name: nats-config"),
			want:     `Deployment/runtime volume/openbao-ca references a ConfigMap that is not on the agent-runtime-lab reference allow-list`,
		},
		{
			name:     "envFrom secret outside the allow-list",
			rendered: mutateRuntimeLab("name: litellm-config", "name: sandboxd-lab/openobserve-otlp"),
			want:     `Deployment/runtime container/runtime envFrom references a Secret that is not on the agent-runtime-lab reference allow-list`,
		},
		{
			name:     "OPENBAO_TOKEN as an env name",
			rendered: mutateRuntimeLab("name: NATS_PASSWORD\n              valueFrom:", "name: OPENBAO_TOKEN\n              valueFrom:"),
			want:     `Deployment/runtime container/runtime names the forbidden setting OPENBAO_TOKEN`,
		},
		{
			name:     "DEV_AUTH embedded in a value",
			rendered: mutateRuntimeLab("key: NATS_ARTCTL_KEYS_PASSWORD", "key: NATS_ARTCTL_KEYS_PASSWORD\n            - name: RUNTIME_SETUP\n              value: set DEV_AUTH=true"),
			want:     `Job/apply-issuers container/apply embeds the forbidden setting DEV_AUTH`,
		},
		{
			name:     "image with a floating :latest tag in a raw manifest",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"runtime-deployment.yaml": strings.Replace(runtimeLabRaw["runtime-deployment.yaml"],
					"image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0", "image: zot.home.laenen.ai/agent-runtime/runtime:latest", 1),
			}),
			want: `runtime-deployment.yaml: Deployment/runtime container/runtime image uses the floating :latest tag`,
		},
		{
			name: "rendered image without a digest pin",
			rendered: mutateRuntimeLab(
				"      containers:\n        - name: runtime\n          image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0@sha256:4444444444444444444444444444444444444444444444444444444444444444",
				"      containers:\n        - name: runtime\n          image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0"),
			want: `Deployment/runtime containers/runtime image is not digest-pinned`,
		},
		{
			name:     "service account outside the fixed set",
			rendered: mutateRuntimeLab("kind: ServiceAccount\nmetadata:\n  name: toolgw", "kind: ServiceAccount\nmetadata:\n  name: extra"),
			want:     `rendered: ServiceAccount/extra is not one of the agent-runtime-lab service accounts runtime, toolgw, apigw`,
		},
		{
			name:     "service account in a raw manifest outside the fixed set",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"serviceaccounts.yaml": "apiVersion: v1\nkind: ServiceAccount\nmetadata:\n  name: artctl\n  namespace: agent-runtime-lab\n",
			}),
			want: `serviceaccounts.yaml: ServiceAccount/artctl is not one of the agent-runtime-lab service accounts runtime, toolgw, apigw`,
		},
		{
			name:     "cluster-scoped object",
			rendered: mutateRuntimeLab("kind: Service\nmetadata:\n  name: restate", "kind: ClusterRoleBinding\nmetadata:\n  name: restate"),
			want:     "rendered: ClusterRoleBinding/restate is not an approved namespaced object",
		},
		{
			name: "secret reference in an ephemeral container outside the allow-list",
			rendered: mutateRuntimeLab(
				"      volumes:\n",
				"      ephemeralContainers:\n        - name: debug\n          env:\n            - name: DEBUG_HEADERS\n              valueFrom:\n                secretKeyRef:\n                  name: nats-jetstream\n                  key: ca.pem\n      volumes:\n"),
			want: `Deployment/runtime container/debug env/DEBUG_HEADERS references a Secret that is not on the agent-runtime-lab reference allow-list`,
		},
		{
			name: "image in an ephemeral container without a digest pin",
			rendered: mutateRuntimeLab(
				"      volumes:\n",
				"      ephemeralContainers:\n        - name: debug\n          image: zot.home.laenen.ai/agent-runtime/lab-ops:lab-r0\n      volumes:\n"),
			want: `Deployment/runtime ephemeralContainers/debug image is not digest-pinned`,
		},
		{
			name:     "image in an ephemeral container with a floating :latest tag in a raw manifest",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"runtime-deployment.yaml": strings.Replace(runtimeLabRaw["runtime-deployment.yaml"],
					"                  key: NATS_RUNTIME_PASSWORD\n",
					"                  key: NATS_RUNTIME_PASSWORD\n      ephemeralContainers:\n        - name: debug\n          image: zot.home.laenen.ai/agent-runtime/lab-ops:latest\n", 1),
			}),
			want: `runtime-deployment.yaml: Deployment/runtime container/debug image uses the floating :latest tag`,
		},
		{
			name: "rendered Service sets the deprecated spec.loadBalancerIP",
			rendered: mutateRuntimeLab("spec:\n  type: LoadBalancer\n",
				"spec:\n  type: LoadBalancer\n  loadBalancerIP: 192.168.10.253\n"),
			want: `rendered: Service/apigw sets the deprecated spec.loadBalancerIP; the agent-runtime-lab policy allows a LoadBalancer address only through the lbipam.cilium.io/ips annotation`,
		},
		{
			name:     "raw Service sets the deprecated spec.loadBalancerIP",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"spec:\n  type: LoadBalancer\n", "spec:\n  type: LoadBalancer\n  loadBalancerIP: 192.168.10.253\n", 1),
			}),
			want: `apigw-deployment.yaml: Service/apigw sets the deprecated spec.loadBalancerIP; the agent-runtime-lab policy allows a LoadBalancer address only through the lbipam.cilium.io/ips annotation`,
		},
		{
			name:     "rendered Service of type NodePort",
			rendered: mutateRuntimeLab("spec:\n  clusterIP: None\n", "spec:\n  clusterIP: None\n  type: NodePort\n"),
			want:     `rendered: Service/restate is of type NodePort, which the agent-runtime-lab policy refuses`,
		},
		{
			name:     "raw Service of type NodePort",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"spec:\n  type: LoadBalancer\n", "spec:\n  type: NodePort\n", 1),
			}),
			want: `apigw-deployment.yaml: Service/apigw is of type NodePort, which the agent-runtime-lab policy refuses`,
		},
		{
			name:     "rendered second LoadBalancer Service",
			rendered: mutateRuntimeLab("spec:\n  clusterIP: None\n", "spec:\n  clusterIP: None\n  type: LoadBalancer\n"),
			want:     `rendered: Service/restate is a LoadBalancer Service, but only Service/apigw may be one in agent-runtime-lab`,
		},
		{
			name:     "raw second LoadBalancer Service",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": runtimeLabRaw["apigw-deployment.yaml"] + `---
apiVersion: v1
kind: Service
metadata:
  name: extra
  namespace: agent-runtime-lab
spec:
  type: LoadBalancer
`,
			}),
			want: `apigw-deployment.yaml: Service/extra is a LoadBalancer Service, but only Service/apigw may be one in agent-runtime-lab`,
		},
		{
			name:     "rendered apigw without the address claim",
			rendered: mutateRuntimeLab("  annotations:\n    lbipam.cilium.io/ips: \"192.168.10.253\"\n", ""),
			want:     `rendered: Service/apigw does not claim the address "192.168.10.253" through the lbipam.cilium.io/ips annotation`,
		},
		{
			name:     "rendered apigw claiming a different address",
			rendered: mutateRuntimeLab("lbipam.cilium.io/ips: \"192.168.10.253\"", "lbipam.cilium.io/ips: \"192.168.10.252\""),
			want:     `rendered: Service/apigw does not claim the address "192.168.10.253" through the lbipam.cilium.io/ips annotation`,
		},
		{
			name: "rendered stream without the apigw Service",
			rendered: mutateRuntimeLab(
				"---\napiVersion: v1\nkind: Service\nmetadata:\n  name: apigw\n  namespace: agent-runtime-lab\n  annotations:\n    lbipam.cilium.io/ips: \"192.168.10.253\"\nspec:\n  type: LoadBalancer\n",
				""),
			want: `the rendered stream ships no Service/apigw, but the agent-runtime-lab policy requires the lab's public LoadBalancer gateway`,
		},
		{
			name:     "rendered apigw not a LoadBalancer",
			rendered: mutateRuntimeLab("spec:\n  type: LoadBalancer\n", "spec:\n  type: ClusterIP\n"),
			want:     `rendered: Service/apigw is not a LoadBalancer Service, but the agent-runtime-lab policy requires the public gateway to stay one`,
		},
		{
			name: "rendered apigw renamed out of the Deployment inventory",
			rendered: mutateRuntimeLab(
				"kind: Deployment\nmetadata:\n  name: apigw\n  namespace: agent-runtime-lab",
				"kind: Deployment\nmetadata:\n  name: apigw-renamed\n  namespace: agent-runtime-lab"),
			want: `rendered: Deployment/apigw-renamed is not one of the agent-runtime-lab Deployments runtime, apigw, toolsd`,
		},
		{
			name: "rendered apigw renamed and claiming the runtime's OpenBao role",
			rendered: strings.Replace(
				mutateRuntimeLab("kind: Deployment\nmetadata:\n  name: apigw\n  namespace: agent-runtime-lab",
					"kind: Deployment\nmetadata:\n  name: apigw-renamed\n  namespace: agent-runtime-lab"),
				"value: ar-apigw", "value: ar-runtime", 1),
			want: `rendered: Deployment/apigw-renamed is not one of the agent-runtime-lab Deployments runtime, apigw, toolsd`,
		},
		{
			name:     "raw Deployment renamed out of the inventory",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"kind: Deployment\nmetadata:\n  name: apigw\n", "kind: Deployment\nmetadata:\n  name: apigw-renamed\n", 1),
			}),
			want: `apigw-deployment.yaml: Deployment/apigw-renamed is not one of the agent-runtime-lab Deployments runtime, apigw, toolsd`,
		},
		{
			name: "rendered fourth Deployment outside the inventory",
			rendered: runtimeLabRendered + `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: extra
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      containers:
        - name: extra
          image: zot.home.laenen.ai/agent-runtime/lab-ops:lab-r0@sha256:5555555555555555555555555555555555555555555555555555555555555555
`,
			want: `rendered: Deployment/extra is not one of the agent-runtime-lab Deployments runtime, apigw, toolsd`,
		},
		{
			name:     "raw fourth Deployment outside the inventory",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": runtimeLabRaw["apigw-deployment.yaml"] + `---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: extra
  namespace: agent-runtime-lab
spec:
  template:
    spec:
      containers:
        - name: extra
          image: zot.home.laenen.ai/agent-runtime/lab-ops:lab-r0
`,
			}),
			want: `apigw-deployment.yaml: Deployment/extra is not one of the agent-runtime-lab Deployments runtime, apigw, toolsd`,
		},
		{
			name: "rendered stream without the toolsd Deployment",
			rendered: mutateRuntimeLab(
				"---\napiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: toolsd\n  namespace: agent-runtime-lab\nspec:\n  template:\n    spec:\n      containers:\n        - name: toolsd\n          image: zot.home.laenen.ai/agent-runtime/toolsd:lab-r0@sha256:7777777777777777777777777777777777777777777777777777777777777777\n",
				""),
			want: `the rendered stream ships no Deployment/toolsd, but the agent-runtime-lab policy requires it`,
		},
		{
			name:     "rendered apigw without its OpenBao role",
			rendered: mutateRuntimeLab("            - name: OPENBAO_K8S_ROLE\n              value: ar-apigw\n", ""),
			want:     `rendered: Deployment/apigw container/apigw sets OPENBAO_K8S_ROLE, want "ar-apigw"`,
		},
		{
			name:     "rendered apigw claiming the runtime's OpenBao role",
			rendered: mutateRuntimeLab("              value: ar-apigw", "              value: ar-runtime"),
			want:     `rendered: Deployment/apigw container/apigw sets OPENBAO_K8S_ROLE, want "ar-apigw"`,
		},
		{
			name:     "raw apigw claiming the runtime's OpenBao role",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"value: ar-apigw", "value: ar-runtime", 1),
			}),
			want: `apigw-deployment.yaml: Deployment/apigw container/apigw sets OPENBAO_K8S_ROLE, want "ar-apigw"`,
		},
		{
			name:     "rendered runtime without its OpenBao CA cert",
			rendered: mutateRuntimeLab("            - name: OPENBAO_CACERT\n              value: /etc/agent-runtime/openbao/ca.crt\n", ""),
			want:     `rendered: Deployment/runtime container/runtime sets no OPENBAO_CACERT; the OpenBao Kubernetes login requires it`,
		},
		{
			name:     "raw runtime without its OpenBao CA cert",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"runtime-deployment.yaml": strings.Replace(runtimeLabRaw["runtime-deployment.yaml"],
					"            - name: OPENBAO_CACERT\n              value: /etc/agent-runtime/openbao/ca.crt\n", "", 1),
			}),
			want: `runtime-deployment.yaml: Deployment/runtime container/runtime sets no OPENBAO_CACERT; the OpenBao Kubernetes login requires it`,
		},
		{
			name:     "rendered runtime without its OpenBao address",
			rendered: mutateRuntimeLab("            - name: OPENBAO_ADDR\n              value: https://192.168.10.243:8200\n", ""),
			want:     `rendered: Deployment/runtime container/runtime sets no OPENBAO_ADDR; the OpenBao Kubernetes login requires it`,
		},
		{
			name:     "rendered runtime with a non-Kubernetes OpenBao auth method",
			rendered: mutateRuntimeLab("              value: kubernetes\n", "              value: userpass\n"),
			want:     `rendered: Deployment/runtime container/runtime sets OPENBAO_AUTH, want "kubernetes"`,
		},
		{
			name:     "rendered runtime pointing at another Kubernetes auth mount",
			rendered: mutateRuntimeLab("              value: kubernetes-pn55\n", "              value: kubernetes-dev\n"),
			want:     `rendered: Deployment/runtime container/runtime sets OPENBAO_K8S_MOUNT, want "kubernetes-pn55"`,
		},
		{
			name:     "rendered runtime with a foreign transit mount",
			rendered: mutateRuntimeLab("              value: ar-transit\n", "              value: transit\n"),
			want:     `rendered: Deployment/runtime container/runtime sets OPENBAO_TRANSIT_MOUNT, want "ar-transit"`,
		},
		{
			name:     "rendered apigw running under the runtime's ServiceAccount",
			rendered: mutateRuntimeLab("      serviceAccountName: apigw", "      serviceAccountName: runtime"),
			want:     `rendered: Deployment/apigw runs under a serviceAccountName other than "apigw"`,
		},
		{
			name:     "rendered runtime's projected token without an expiry",
			rendered: mutateRuntimeLab("                  expirationSeconds: 3600\n", ""),
			want:     `rendered: Deployment/runtime mounts no projected ServiceAccount token with an expirationSeconds; the OpenBao login needs the pod's own expiring credential`,
		},
		{
			name: "rendered apigw with an env-less second container beside the login",
			rendered: mutateRuntimeLab(
				"            - name: OPENBAO_TRANSIT_MOUNT\n              value: ar-transit\n      volumes:",
				"            - name: OPENBAO_TRANSIT_MOUNT\n              value: ar-transit\n        - name: sidecar\n          image: zot.home.laenen.ai/agent-runtime/apigw:lab-r0@sha256:6666666666666666666666666666666666666666666666666666666666666666\n      volumes:"),
			want: `rendered: Deployment/apigw container/sidecar is an additional non-init container beside the login's main one; the agent-runtime-lab policy refuses it in R0`,
		},
		{
			name:     "raw apigw with an env-less second container beside the login",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"            - name: OPENBAO_TRANSIT_MOUNT\n              value: ar-transit\n      volumes:",
					"            - name: OPENBAO_TRANSIT_MOUNT\n              value: ar-transit\n        - name: sidecar\n          image: zot.home.laenen.ai/agent-runtime/apigw:lab-r0\n      volumes:", 1),
			}),
			want: `apigw-deployment.yaml: Deployment/apigw container/sidecar is an additional non-init container beside the login's main one; the agent-runtime-lab policy refuses it in R0`,
		},
		{
			name: "rendered apigw with its main container renamed",
			rendered: mutateRuntimeLab(
				"      containers:\n        - name: apigw\n          image:",
				"      containers:\n        - name: gateway\n          image:"),
			want: `rendered: Deployment/apigw ships no container named "apigw" to hold the OpenBao login in`,
		},
		{
			name: "rendered apigw without its input age identity file",
			rendered: mutateRuntimeLab(
				"- name: INPUT_AGE_IDENTITY_FILE\n              value: /etc/agent-runtime/keys/input-age-identity.key\n            - name: OPENBAO_ADDR",
				"- name: OPENBAO_ADDR"),
			want: `rendered: Deployment/apigw container/apigw sets no INPUT_AGE_IDENTITY_FILE; the agent-runtime-lab policy requires the shared input age identity`,
		},
		{
			name: "rendered runtime without its input age identity file",
			rendered: mutateRuntimeLab(
				"- name: INPUT_AGE_IDENTITY_FILE\n              value: /etc/agent-runtime/keys/input-age-identity.key\n            - name: NATS_PASSWORD",
				"- name: NATS_PASSWORD"),
			want: `rendered: Deployment/runtime container/runtime sets no INPUT_AGE_IDENTITY_FILE; the agent-runtime-lab policy requires the shared input age identity`,
		},
		{
			name: "rendered runtime pointing its input age identity somewhere else",
			rendered: mutateRuntimeLab(
				"              value: /etc/agent-runtime/keys/input-age-identity.key\n            - name: NATS_PASSWORD",
				"              value: /etc/agent-runtime/ephemeral.key\n            - name: NATS_PASSWORD"),
			want: `rendered: Deployment/runtime container/runtime sets INPUT_AGE_IDENTITY_FILE, want "/etc/agent-runtime/keys/input-age-identity.key"`,
		},
		{
			name:     "raw apigw without its input age identity file",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"- name: INPUT_AGE_IDENTITY_FILE\n              value: /etc/agent-runtime/keys/input-age-identity.key\n            - name: OPENBAO_ADDR", "- name: OPENBAO_ADDR", 1),
			}),
			want: `apigw-deployment.yaml: Deployment/apigw container/apigw sets no INPUT_AGE_IDENTITY_FILE; the agent-runtime-lab policy requires the shared input age identity`,
		},
		{
			name: "rendered apigw staging the identity from a different Secret",
			rendered: mutateRuntimeLab(
				"              value: ar-transit\n      volumes:\n        - name: age-key\n          secret:\n            secretName: input-age-identity",
				"              value: ar-transit\n      volumes:\n        - name: age-key\n          secret:\n            secretName: caller-keys-apigw"),
			want: `rendered: Deployment/apigw mounts no input-age-identity Secret volume; the shared input age identity must be staged from exactly that Secret`,
		},
		{
			name: "rendered runtime staging the identity from a different Secret",
			rendered: mutateRuntimeLab(
				"        - name: age-key\n          secret:\n            secretName: input-age-identity",
				"        - name: age-key\n          secret:\n            secretName: caller-keys-runtime"),
			want: `rendered: Deployment/runtime mounts no input-age-identity Secret volume; the shared input age identity must be staged from exactly that Secret`,
		},
		{
			name:     "raw apigw staging the identity from a different Secret",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"              value: ar-transit\n      volumes:\n        - name: age-key\n          secret:\n            secretName: input-age-identity",
					"              value: ar-transit\n      volumes:\n        - name: age-key\n          secret:\n            secretName: caller-keys-apigw", 1),
			}),
			want: `apigw-deployment.yaml: Deployment/apigw mounts no input-age-identity Secret volume; the shared input age identity must be staged from exactly that Secret`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rendered := tc.rendered
			raw := tc.raw
			if raw == nil {
				raw = runtimeLabRaw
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

// foundValueCanary stands where a credential never belongs: each subtest of
// TestRuntimeLabGuardNeverEchoesFoundValues plants it in one audited field,
// and the violation that refusal produces must name the object, the
// container and the variable — never the value that was found, which is
// exactly where a leaked credential would end up.
const foundValueCanary = "hvc-labguards-canary-4c61-never-echo"

// TestRuntimeLabGuardNeverEchoesFoundValues drives one credential-like
// canary per audited field. Every subtest asserts the refusal still fires
// and that the canary appears in no violation line the guard prints.
func TestRuntimeLabGuardNeverEchoesFoundValues(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rendered string
		raw      map[string]string
		want     string
	}{
		{
			name:     "canary as the rendered apigw OpenBao role",
			rendered: mutateRuntimeLab("              value: ar-apigw\n", "              value: "+foundValueCanary+"\n"),
			want:     `rendered: Deployment/apigw container/apigw sets OPENBAO_K8S_ROLE, want "ar-apigw"`,
		},
		{
			name:     "canary as the raw apigw OpenBao role",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"apigw-deployment.yaml": strings.Replace(runtimeLabRaw["apigw-deployment.yaml"],
					"value: ar-apigw", "value: "+foundValueCanary, 1),
			}),
			want: `apigw-deployment.yaml: Deployment/apigw container/apigw sets OPENBAO_K8S_ROLE, want "ar-apigw"`,
		},
		{
			name:     "canary as the rendered apigw ServiceAccount",
			rendered: mutateRuntimeLab("      serviceAccountName: apigw\n", "      serviceAccountName: "+foundValueCanary+"\n"),
			want:     `rendered: Deployment/apigw runs under a serviceAccountName other than "apigw"`,
		},
		{
			name:     "canary as the referenced Secret of a rendered env entry",
			rendered: mutateRuntimeLab("name: nats-accounts\n                  key: NATS_RUNTIME_PASSWORD", "name: "+foundValueCanary+"\n                  key: NATS_RUNTIME_PASSWORD"),
			want:     `Deployment/runtime container/runtime env/NATS_PASSWORD references a Secret that is not on the agent-runtime-lab reference allow-list`,
		},
		{
			name:     "canary as the namespace of a rendered object",
			rendered: mutateRuntimeLab("kind: Service\nmetadata:\n  name: restate\n  namespace: agent-runtime-lab\n", "kind: Service\nmetadata:\n  name: restate\n  namespace: "+foundValueCanary+"\n"),
			want:     `rendered: Service/restate has a namespace other than agent-runtime-lab, which the raw and rendered forms must both pin`,
		},
		{
			name:     "canary as a rendered image without a digest pin",
			rendered: mutateRuntimeLab("zot.home.laenen.ai/agent-runtime/runtime:lab-r0@sha256:4444444444444444444444444444444444444444444444444444444444444444", "zot.home.laenen.ai/agent-runtime/"+foundValueCanary+":lab-r0"),
			want:     `Deployment/runtime initContainers/stage-keys image is not digest-pinned`,
		},
		{
			name:     "canary as a raw floating :latest image",
			rendered: runtimeLabRendered,
			raw: runtimeLabTree(map[string]string{
				"runtime-deployment.yaml": strings.Replace(runtimeLabRaw["runtime-deployment.yaml"],
					"image: zot.home.laenen.ai/agent-runtime/runtime:lab-r0", "image: zot.home.laenen.ai/agent-runtime/"+foundValueCanary+":latest", 1),
			}),
			want: `runtime-deployment.yaml: Deployment/runtime container/runtime image uses the floating :latest tag`,
		},
		{
			name: "canary as the rendered runtime's input age identity path",
			rendered: mutateRuntimeLab("              value: /etc/agent-runtime/keys/input-age-identity.key\n            - name: NATS_PASSWORD",
				"              value: "+foundValueCanary+"\n            - name: NATS_PASSWORD"),
			want: `rendered: Deployment/runtime container/runtime sets INPUT_AGE_IDENTITY_FILE, want "/etc/agent-runtime/keys/input-age-identity.key"`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			raw := tc.raw
			if raw == nil {
				raw = runtimeLabRaw
			}
			renderedPath, manifestDir := manifestTree(t, tc.rendered, raw)
			err := checkManifest(renderedPath, manifestDir)
			if err == nil {
				t.Fatalf("checkManifest passed the %q canary, want the violation", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkManifest = %q, want a violation containing %q", err.Error(), tc.want)
			}
			if strings.Contains(err.Error(), foundValueCanary) {
				t.Fatalf("checkManifest echoed the planted canary: %s", err.Error())
			}
		})
	}
}

// TestRuntimeLabGuardAcceptsOpenobserveOTLP pins the one homelab-owned
// credential Secret this set may consume — openobserve-otlp — and the form
// it may be consumed in: an env entry or an envFrom block passes, while the
// mutation case above refuses the same name as a volume.
func TestRuntimeLabGuardAcceptsOpenobserveOTLP(t *testing.T) {
	t.Parallel()
	rendered := mutateRuntimeLab("name: nats-accounts\n                  key: NATS_RUNTIME_PASSWORD",
		"name: openobserve-otlp\n                  key: OTEL_EXPORTER_OTLP_HEADERS")
	renderedPath, manifestDir := manifestTree(t, rendered, runtimeLabRaw)
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest with an openobserve-otlp secretKeyRef = %v, want nil", err)
	}
}

// TestSandboxdPolicyRefusesUnapprovedKinds pins the scoping in the other
// direction: the sandboxd-lab policy must stay exactly as strict as the
// single-namespace guard on main — no Deployment and no ServiceAccount may
// ship there, whatever the newer lab's policy allows its own set.
func TestSandboxdPolicyRefusesUnapprovedKinds(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		kind       string
		apiVersion string
	}{
		{kind: "ServiceAccount", apiVersion: "v1"},
		{kind: "Deployment", apiVersion: "apps/v1"},
	} {
		t.Run(tc.kind, func(t *testing.T) {
			t.Parallel()
			rendered := goldenRendered + "---\napiVersion: " + tc.apiVersion +
				"\nkind: " + tc.kind + "\nmetadata:\n  name: intruder\n  namespace: sandboxd-lab\n"
			renderedPath, manifestDir := manifestTree(t, rendered, goldenRaw)
			err := checkManifest(renderedPath, manifestDir)
			if err == nil {
				t.Fatalf("checkManifest accepted a %s in sandboxd-lab, want a refusal", tc.kind)
			}
			want := tc.kind + "/intruder is not an approved namespaced object"
			if !strings.Contains(err.Error(), want) {
				t.Fatalf("checkManifest = %q, want a violation containing %q", err.Error(), want)
			}
		})
	}
}

// TestSandboxdPolicyStillAllowsItsOwnInventory pins the scoping: the
// sandboxd-lab policy keeps accepting the Flux-owned openobserve-otlp
// Secret reference its DaemonSet carries, so the agent-runtime-lab reference
// allow-list cannot leak into the older lab's audit.
func TestSandboxdPolicyStillAllowsItsOwnInventory(t *testing.T) {
	t.Parallel()
	rendered := goldenRendered + `---
apiVersion: apps/v1
kind: DaemonSet
metadata:
  name: sandboxd-otlp
  namespace: sandboxd-lab
spec:
  template:
    spec:
      containers:
        - name: sandboxd
          image: zot.home.laenen.ai/agent-runtime/sandboxd@sha256:2222222222222222222222222222222222222222222222222222222222222222
          envFrom:
            - secretRef:
                name: openobserve-otlp
                optional: true
`
	renderedPath, manifestDir := manifestTree(t, rendered, goldenRaw)
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest with the sandboxd openobserve-otlp reference = %v, want nil", err)
	}
}

// TestSandboxdPolicyHasNoServiceRules pins the scoping of the Service guards:
// the sandboxd-lab policy configures none, so its historical Service shapes —
// whatever type and address field they carry — keep passing; only a policy
// that names its LoadBalancer binds its set to the Service rules.
func TestSandboxdPolicyHasNoServiceRules(t *testing.T) {
	t.Parallel()
	rendered := mutate("spec:\n  clusterIP: None\n",
		"spec:\n  clusterIP: None\n  type: NodePort\n  loadBalancerIP: 192.168.10.99\n")
	renderedPath, manifestDir := manifestTree(t, rendered, goldenRaw)
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest on a NodePort sandboxd Service = %v, want nil: the sandboxd policy configures no Service rules", err)
	}
}
