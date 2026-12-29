package main

import (
	"strings"
	"testing"
)

const (
	apphostLabImage  = "zot.home.laenen.ai/agent-runtime/apphost:lab-r1"
	apphostLabDigest = "@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
)

const apphostLabServiceAccount = `apiVersion: v1
kind: ServiceAccount
metadata:
  name: apphost
  namespace: apphost-lab
automountServiceAccountToken: false
`

const apphostLabDeployment = `apiVersion: v1
kind: Service
metadata:
  name: apphost
  namespace: apphost-lab
  annotations:
    lbipam.cilium.io/ips: "192.168.10.254"
spec:
  type: LoadBalancer
  selector:
    app.kubernetes.io/name: apphost
  ports:
    - name: https
      port: 443
      targetPort: 8443
---
apiVersion: v1
kind: Service
metadata:
  name: apphost-admin
  namespace: apphost-lab
spec:
  type: ClusterIP
  selector:
    app.kubernetes.io/name: apphost
  ports:
    - name: admin
      port: 9443
      targetPort: 9443
---
apiVersion: apps/v1
kind: Deployment
metadata:
  name: apphost
  namespace: apphost-lab
spec:
  replicas: 1
  template:
    spec:
      serviceAccountName: apphost
      automountServiceAccountToken: false
      terminationGracePeriodSeconds: 20
      securityContext:
        runAsNonRoot: true
        runAsUser: 65532
        runAsGroup: 65532
        seccompProfile:
          type: RuntimeDefault
      containers:
        - name: apphost
          image: ` + apphostLabImage + apphostLabDigest + `
          args: ["serve", "--dev-lab"]
          env:
            - name: APPHOST_PRODUCTION
              value: "false"
            - name: POD_IP
              valueFrom:
                fieldRef:
                  fieldPath: status.podIP
            - name: APPHOST_HEALTH_LISTEN
              value: "$(POD_IP):9090"
            - name: APPHOST_LISTEN
              value: ":8443"
            - name: APPHOST_ADMIN_LISTEN
              value: ":9443"
            - name: APPHOST_APPS_FILE
              value: /etc/apphost/config/apps.yaml
            - name: APPHOST_ADMINS_FILE
              value: /etc/apphost/config/admins.yaml
            - name: APPHOST_DATABASE_URL
              valueFrom:
                secretKeyRef:
                  name: apphost-lab-pg
                  key: database_url
            - name: PGSSLROOTCERT
              value: /etc/apphost/postgres/ca.crt
            - name: APPHOST_ADMIN_TLS_CERT_FILE
              value: /etc/apphost/admin-tls/tls.crt
            - name: APPHOST_ADMIN_TLS_KEY_FILE
              value: /etc/apphost/admin-tls/tls.key
            - name: APPHOST_BLOB_BACKEND
              value: s3
            - name: APPHOST_S3_CREDENTIALS_FILE
              value: /etc/apphost/s3/credentials.json
            - name: APPHOST_S3_INSECURE
              value: "false"
            - name: APPHOST_PAGE_TOKEN_KEY_FILE
              value: /etc/apphost/page-key/page-token.key
          envFrom:
            - configMapRef:
                name: apphost-s3
            - secretRef:
                name: openobserve-otlp
                optional: true
          ports:
            - name: https
              containerPort: 8443
            - name: admin
              containerPort: 9443
            - name: health
              containerPort: 9090
          readinessProbe:
            httpGet:
              path: /readyz
              port: health
          livenessProbe:
            httpGet:
              path: /healthz
              port: health
          securityContext:
            allowPrivilegeEscalation: false
            readOnlyRootFilesystem: true
            capabilities:
              drop: ["ALL"]
          resources:
            requests:
              cpu: 100m
              memory: 128Mi
            limits:
              cpu: "1"
              memory: 512Mi
          volumeMounts:
            - name: config
              mountPath: /etc/apphost/config
            - name: pg
              mountPath: /etc/apphost/postgres
            - name: hdm-tls
              mountPath: /etc/apphost/hdm-tls
            - name: admin-tls
              mountPath: /etc/apphost/admin-tls
            - name: s3
              mountPath: /etc/apphost/s3
            - name: page-key
              mountPath: /etc/apphost/page-key
      volumes:
        - name: config
          configMap:
            name: apphost-apps
        - name: pg
          secret:
            secretName: apphost-lab-pg
        - name: hdm-tls
          secret:
            secretName: apphost-hdm-tls
        - name: admin-tls
          secret:
            secretName: apphost-lab-admin-tls
        - name: s3
          secret:
            secretName: apphost-lab-s3
        - name: page-key
          secret:
            secretName: apphost-lab-page-key
`

const apphostLabNetworkPolicy = `apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: apphost
  namespace: apphost-lab
spec:
  podSelector:
    matchLabels:
      app.kubernetes.io/name: apphost
  policyTypes: ["Ingress", "Egress"]
  ingress:
    - ports:
        - port: 8443
    - from:
        - podSelector:
            matchLabels:
              app.kubernetes.io/name: apphost-admin-client
      ports:
        - port: 9443
    - from:
        - ipBlock:
            cidr: 192.168.10.0/24
      ports:
        - port: 9090
  egress:
    - to:
        - namespaceSelector:
            matchLabels:
              kubernetes.io/metadata.name: kube-system
          podSelector:
            matchLabels:
              k8s-app: kube-dns
      ports:
        - port: 53
          protocol: UDP
        - port: 53
          protocol: TCP
    - to:
        - ipBlock:
            cidr: 192.168.10.244/32
      ports:
        - port: 5432
    - to:
        - ipBlock:
            cidr: 0.0.0.0/0
      ports:
        - port: 443
`

const apphostLabConfigMaps = `apiVersion: v1
kind: ConfigMap
metadata:
  name: apphost-s3
  namespace: apphost-lab
data:
  APPHOST_S3_ENDPOINT: s3.home.laenen.ai
  APPHOST_S3_BUCKET: apphost-lab
  APPHOST_S3_REGION: us-east-1
---
apiVersion: v1
kind: ConfigMap
metadata:
  name: apphost-admins
  namespace: apphost-lab
data:
  admins.yaml: |
    admins:
      - name: lab-lead
        client_cert_sha256: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
---
`

var apphostLabRendered = apphostLabServiceAccount + "---\n" + apphostLabConfigMaps +
	apphostLabDeployment + "---\n" + apphostLabNetworkPolicy

func apphostLabRaw() map[string]string {
	return map[string]string{
		"kustomization.yaml": `apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
namespace: apphost-lab
resources:
  - serviceaccount.yaml
  - apphost-deployment.yaml
  - networkpolicy.yaml
`,
		"serviceaccount.yaml":     apphostLabServiceAccount,
		"apphost-deployment.yaml": strings.Replace(apphostLabDeployment, apphostLabDigest, "", 1),
		"networkpolicy.yaml":      apphostLabNetworkPolicy,
	}
}

func apphostLabTree(overrides map[string]string) map[string]string {
	raw := apphostLabRaw()
	for name, content := range overrides {
		raw[name] = content
	}
	return raw
}

func mutateApphostLab(from, to string) string {
	return strings.Replace(apphostLabRendered, from, to, 1)
}

func TestApphostLabGuardAcceptsConformingTree(t *testing.T) {
	t.Parallel()
	renderedPath, manifestDir := manifestTree(t, apphostLabRendered, apphostLabRaw())
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest on the conforming apphost-lab tree = %v, want nil", err)
	}
}

func TestApphostLabGuardAllowsNonProductionSettingsAbsent(t *testing.T) {
	t.Parallel()
	rendered := mutateApphostLab("            - name: APPHOST_PRODUCTION\n              value: \"false\"\n", "")
	rendered = strings.Replace(rendered, "            - name: APPHOST_S3_INSECURE\n              value: \"false\"\n", "", 1)
	renderedPath, manifestDir := manifestTree(t, rendered, apphostLabRaw())
	if err := checkManifest(renderedPath, manifestDir); err != nil {
		t.Fatalf("checkManifest with optional non-production settings absent = %v, want nil", err)
	}
}

func TestApphostLabGuardRefusesOnlyDigestOnOtherwiseCompleteUnbuiltTree(t *testing.T) {
	t.Parallel()
	rendered := strings.Replace(apphostLabRendered, apphostLabDigest, "@sha256:build-first", 1)
	renderedPath, manifestDir := manifestTree(t, rendered, apphostLabRaw())
	err := checkManifest(renderedPath, manifestDir)
	if err == nil {
		t.Fatal("checkManifest accepted sha256:build-first")
	}
	for _, line := range strings.Split(err.Error(), "\n") {
		if !strings.Contains(line, "image is not digest-pinned") {
			t.Fatalf("checkManifest reported more than the unbuilt image: %s", line)
		}
	}
}

func TestApphostLabGuardFailsOnEveryMutation(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name     string
		rendered string
		raw      map[string]string
		want     string
	}{
		{
			name: "Namespace object in the kustomization",
			raw: apphostLabTree(map[string]string{
				"namespace.yaml":     "apiVersion: v1\nkind: Namespace\nmetadata:\n  name: apphost-lab\n",
				"kustomization.yaml": "apiVersion: kustomize.config.k8s.io/v1beta1\nkind: Kustomization\nnamespace: apphost-lab\nresources:\n  - namespace.yaml\n  - serviceaccount.yaml\n  - apphost-deployment.yaml\n  - networkpolicy.yaml\n",
			}),
			want: "must not be shipped: the apphost-lab namespace is owned by the homelab",
		},
		{
			name:     "RBAC object",
			rendered: apphostLabRendered + "---\napiVersion: rbac.authorization.k8s.io/v1\nkind: RoleBinding\nmetadata:\n  name: escape\n  namespace: apphost-lab\n",
			want:     "RoleBinding/escape is not an approved namespaced object",
		},
		{
			name:     "foreign namespace",
			rendered: mutateApphostLab("namespace: apphost-lab\nautomountServiceAccountToken", "namespace: default\nautomountServiceAccountToken"),
			want:     "has a namespace other than apphost-lab",
		},
		{
			name:     "admin port on the LoadBalancer",
			rendered: mutateApphostLab("      targetPort: 8443\n", "      targetPort: 8443\n    - name: admin\n      port: 9443\n      targetPort: 9443\n"),
			want:     "LoadBalancer Service/apphost exposes a port outside the apphost-lab public HTTPS mapping",
		},
		{
			name:     "admin Service is a LoadBalancer",
			rendered: mutateApphostLab("  name: apphost-admin\n  namespace: apphost-lab\nspec:\n  type: ClusterIP", "  name: apphost-admin\n  namespace: apphost-lab\nspec:\n  type: LoadBalancer"),
			want:     "only Service/apphost may be one in apphost-lab",
		},
		{
			name:     "image tag without a digest",
			rendered: strings.Replace(apphostLabRendered, apphostLabDigest, "", 1),
			want:     "Deployment/apphost containers/apphost image is not digest-pinned",
		},
		{
			name:     "writable root filesystem",
			rendered: mutateApphostLab("readOnlyRootFilesystem: true", "readOnlyRootFilesystem: false"),
			want:     "Deployment/apphost container/apphost readOnlyRootFilesystem must be true",
		},
		{
			name:     "root execution allowed",
			rendered: mutateApphostLab("runAsNonRoot: true", "runAsNonRoot: false"),
			want:     "Deployment/apphost runAsNonRoot must be true",
		},
		{
			name:     "seccomp unconfined",
			rendered: mutateApphostLab("type: RuntimeDefault", "type: Unconfined"),
			want:     "Deployment/apphost seccompProfile.type must be RuntimeDefault",
		},
		{
			name:     "seccomp missing",
			rendered: mutateApphostLab("        seccompProfile:\n          type: RuntimeDefault\n", ""),
			want:     "Deployment/apphost seccompProfile.type must be RuntimeDefault",
		},
		{
			name:     "container runAsNonRoot override",
			rendered: mutateApphostLab("          securityContext:\n            allowPrivilegeEscalation: false", "          securityContext:\n            runAsNonRoot: false\n            allowPrivilegeEscalation: false"),
			want:     "Deployment/apphost container/apphost runAsNonRoot must not be false",
		},
		{
			name:     "container seccomp override",
			rendered: mutateApphostLab("          securityContext:\n            allowPrivilegeEscalation: false", "          securityContext:\n            seccompProfile:\n              type: Unconfined\n            allowPrivilegeEscalation: false"),
			want:     "Deployment/apphost container/apphost seccompProfile.type must be RuntimeDefault",
		},
		{
			name:     "privileged container",
			rendered: mutateApphostLab("          securityContext:\n            allowPrivilegeEscalation: false", "          securityContext:\n            privileged: true\n            allowPrivilegeEscalation: false"),
			want:     "Deployment/apphost container/apphost privileged must not be true",
		},
		{
			name:     "host network namespace",
			rendered: mutateApphostLab("      terminationGracePeriodSeconds: 20\n", "      terminationGracePeriodSeconds: 20\n      hostNetwork: true\n"),
			want:     "Deployment/apphost hostNetwork must not be true",
		},
		{
			name:     "host PID namespace",
			rendered: mutateApphostLab("      terminationGracePeriodSeconds: 20\n", "      terminationGracePeriodSeconds: 20\n      hostPID: true\n"),
			want:     "Deployment/apphost hostPID must not be true",
		},
		{
			name:     "host IPC namespace",
			rendered: mutateApphostLab("      terminationGracePeriodSeconds: 20\n", "      terminationGracePeriodSeconds: 20\n      hostIPC: true\n"),
			want:     "Deployment/apphost hostIPC must not be true",
		},
		{
			name:     "Job without seccomp",
			rendered: apphostLabRendered + "---\napiVersion: batch/v1\nkind: Job\nmetadata:\n  name: smoke\n  namespace: apphost-lab\nspec:\n  template:\n    spec:\n      securityContext:\n        runAsNonRoot: true\n      containers: []\n",
			want:     "Job/smoke seccompProfile.type must be RuntimeDefault",
		},
		{
			name:     "hostPath volume",
			rendered: mutateApphostLab("      volumes:\n", "      volumes:\n        - name: host\n          hostPath:\n            path: /var/run\n"),
			want:     "Deployment/apphost volume/host uses forbidden hostPath",
		},
		{
			name:     "hostPort",
			rendered: mutateApphostLab("              containerPort: 8443\n", "              containerPort: 8443\n              hostPort: 18443\n"),
			want:     "Deployment/apphost container/apphost port/https uses forbidden hostPort",
		},
		{
			name:     "privilege escalation",
			rendered: mutateApphostLab("allowPrivilegeEscalation: false", "allowPrivilegeEscalation: true"),
			want:     "Deployment/apphost container/apphost allowPrivilegeEscalation must be false",
		},
		{
			name:     "capability retained",
			rendered: mutateApphostLab(`drop: ["ALL"]`, `drop: ["NET_RAW"]`),
			want:     "Deployment/apphost container/apphost must drop ALL capabilities",
		},
		{
			name:     "missing resource requests",
			rendered: mutateApphostLab("            requests:\n              cpu: 100m\n              memory: 128Mi\n", ""),
			want:     "Deployment/apphost container/apphost must set CPU and memory requests and limits",
		},
		{
			name:     "short shutdown grace period",
			rendered: mutateApphostLab("terminationGracePeriodSeconds: 20", "terminationGracePeriodSeconds: 10"),
			want:     "Deployment/apphost terminationGracePeriodSeconds must be at least 15",
		},
		{
			name:     "multiple replicas",
			rendered: mutateApphostLab("replicas: 1", "replicas: 2"),
			want:     "Deployment/apphost replicas must be 1",
		},
		{
			name:     "wrong ServiceAccount",
			rendered: mutateApphostLab("serviceAccountName: apphost", "serviceAccountName: default"),
			want:     "Deployment/apphost serviceAccountName must be apphost",
		},
		{
			name:     "pod token automounted",
			rendered: mutateApphostLab("      automountServiceAccountToken: false", "      automountServiceAccountToken: true"),
			want:     "Deployment/apphost automountServiceAccountToken must be false",
		},
		{
			name:     "ServiceAccount token automounted",
			rendered: mutateApphostLab("automountServiceAccountToken: false\n---", "automountServiceAccountToken: true\n---"),
			want:     "ServiceAccount/apphost automountServiceAccountToken must be false",
		},
		{
			name:     "health listener not bound to the pod IP",
			rendered: mutateApphostLab(`value: "$(POD_IP):9090"`, `value: "127.0.0.1:9090"`),
			want:     "Deployment/apphost container/apphost APPHOST_HEALTH_LISTEN must be $(POD_IP):9090",
		},
		{
			name:     "dev-lab flag missing",
			rendered: mutateApphostLab(`args: ["serve", "--dev-lab"]`, `args: ["serve"]`),
			want:     "Deployment/apphost container/apphost args must be exactly serve --dev-lab",
		},
		{
			name:     "production mode enabled",
			rendered: mutateApphostLab("- name: APPHOST_PRODUCTION\n              value: \"false\"", "- name: APPHOST_PRODUCTION\n              value: \"true\""),
			want:     "Deployment/apphost container/apphost APPHOST_PRODUCTION must be absent or false",
		},
		{
			name:     "production mode empty",
			rendered: mutateApphostLab("- name: APPHOST_PRODUCTION\n              value: \"false\"", "- name: APPHOST_PRODUCTION\n              value: \"\""),
			want:     "Deployment/apphost container/apphost APPHOST_PRODUCTION must be absent or false",
		},
		{
			name:     "insecure S3 enabled",
			rendered: mutateApphostLab("- name: APPHOST_S3_INSECURE\n              value: \"false\"", "- name: APPHOST_S3_INSECURE\n              value: \"true\""),
			want:     "Deployment/apphost container/apphost APPHOST_S3_INSECURE must be absent or false",
		},
		{
			name:     "Postgres CA environment missing",
			rendered: mutateApphostLab("            - name: PGSSLROOTCERT\n              value: /etc/apphost/postgres/ca.crt\n", ""),
			want:     "Deployment/apphost container/apphost PGSSLROOTCERT must be /etc/apphost/postgres/ca.crt",
		},
		{
			name:     "page key file missing",
			rendered: mutateApphostLab("            - name: APPHOST_PAGE_TOKEN_KEY_FILE\n              value: /etc/apphost/page-key/page-token.key\n", ""),
			want:     "Deployment/apphost container/apphost APPHOST_PAGE_TOKEN_KEY_FILE must be set",
		},
		{
			name:     "admin TLS certificate file missing",
			rendered: mutateApphostLab("            - name: APPHOST_ADMIN_TLS_CERT_FILE\n              value: /etc/apphost/admin-tls/tls.crt\n", ""),
			want:     "Deployment/apphost container/apphost APPHOST_ADMIN_TLS_CERT_FILE must be set",
		},
		{
			name:     "admin TLS key file missing",
			rendered: mutateApphostLab("            - name: APPHOST_ADMIN_TLS_KEY_FILE\n              value: /etc/apphost/admin-tls/tls.key\n", ""),
			want:     "Deployment/apphost container/apphost APPHOST_ADMIN_TLS_KEY_FILE must be set",
		},
		{
			name:     "wrong app TLS Secret",
			rendered: mutateApphostLab("secretName: apphost-hdm-tls", "secretName: apphost-lab-hdm-tls"),
			want:     "references a Secret that is not on the apphost-lab reference allow-list",
		},
		{
			name:     "readiness probe lost",
			rendered: mutateApphostLab("path: /readyz", "path: /healthz"),
			want:     "Deployment/apphost container/apphost readiness probe must use /readyz on the health port",
		},
		{
			name:     "liveness probe lost",
			rendered: mutateApphostLab("path: /healthz", "path: /readyz"),
			want:     "Deployment/apphost container/apphost liveness probe must use /healthz on the health port",
		},
		{
			name:     "homelab S3 credentials replaced",
			rendered: mutateApphostLab("secretName: apphost-lab-s3", "secretName: generated-s3"),
			want:     "references a Secret that is not on the apphost-lab reference allow-list",
		},
		{
			name:     "OTLP Secret mounted as a file",
			rendered: mutateApphostLab("secretName: apphost-lab-page-key", "secretName: openobserve-otlp"),
			want:     "references an env-only Secret as a volume",
		},
		{
			name:     "LoadBalancerIP instead of annotation",
			rendered: mutateApphostLab("spec:\n  type: LoadBalancer", "spec:\n  loadBalancerIP: 192.168.10.254\n  type: LoadBalancer"),
			want:     "sets the deprecated spec.loadBalancerIP",
		},
		{
			name:     "wrong S3 region",
			rendered: mutateApphostLab("APPHOST_S3_REGION: us-east-1", "APPHOST_S3_REGION: home"),
			want:     "ConfigMap/apphost-s3 APPHOST_S3_REGION must be us-east-1",
		},
		{
			name:     "S3 placeholder remains",
			rendered: mutateApphostLab("s3.home.laenen.ai", "TBD-homelab"),
			want:     "forbidden setting TBD-homelab",
		},
		{
			name:     "LoadBalancer placeholder remains",
			rendered: mutateApphostLab("192.168.10.254", "TBD-homelab"),
			want:     "forbidden setting TBD-homelab",
		},
		{
			name:     "network CIDR placeholder remains",
			rendered: mutateApphostLab("192.168.10.244/32", "TBD-homelab"),
			want:     "forbidden setting TBD-homelab",
		},
		{
			name:     "admin pin placeholder remains",
			rendered: mutateApphostLab("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@"),
			want:     "forbidden setting @APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			rendered := tc.rendered
			if rendered == "" {
				rendered = apphostLabRendered
			}
			raw := tc.raw
			if raw == nil {
				raw = apphostLabRaw()
			}
			renderedPath, manifestDir := manifestTree(t, rendered, raw)
			err := checkManifest(renderedPath, manifestDir)
			if err == nil {
				t.Fatalf("checkManifest passed %q, want a refusal", tc.name)
			}
			if !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("checkManifest = %q, want a violation containing %q", err, tc.want)
			}
		})
	}
}
