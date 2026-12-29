package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"
)

// labPolicy is the guard policy of one lab namespace: what its manifest set
// may ship and reference. The sandboxd lab owns its namespace object and keeps
// its historical rules; the runtime lab is homelab Flux territory and may ship
// neither a Namespace object nor anything outside its own inventory.
type labPolicy struct {
	// allowNamespaceObject: the lab ships its own Namespace manifest.
	allowNamespaceObject bool
	// namespacedKinds are the object kinds this namespace's manifest set may
	// ship besides the namespace itself; anything else is cluster-scoped or
	// unknown, and the lab has no business creating it. A nil list allows
	// nothing but the namespace, and each namespace carries its own list:
	// what one lab may ship never widens what another may.
	namespacedKinds []string
	// serviceAccounts are the only ServiceAccount names the set may ship; a
	// nil list does not restrict the names.
	serviceAccounts []string
	// referenceableSecrets and referenceableConfigMaps are the only object
	// names the manifests may reference in any form (secretKeyRef, secretRef,
	// configMapKeyRef, configMapRef, secret and configMap volumes, projected
	// sources). A nil map does not check references.
	referenceableSecrets    map[string]bool
	referenceableConfigMaps map[string]bool
	// envOnlySecrets are Secret names the set may additionally reference
	// through env entries and envFrom blocks alone — never as a volume or
	// projected source — so a credential Secret the pods consume can never
	// quietly become file content. A nil map adds no names.
	envOnlySecrets map[string]bool
	// forbiddenSettings are strings no scalar in the manifests may contain; a
	// nil list does not check. Violations never echo the offending value.
	forbiddenSettings []string
	// services, when non-nil, guards the Service objects this set may
	// ship: no Service may claim a fixed address through the deprecated
	// spec.loadBalancerIP or be of type NodePort, the only LoadBalancer
	// Service is the named one, and the rendered form of that Service must
	// carry exactly the required address claim.
	services *serviceRules
	// openBaoDeployments, when non-empty, holds every Deployment the set
	// must ship with the lab's OpenBao login: its own ServiceAccount, the
	// exact Kubernetes auth role, and the shared login shape the audit
	// checks, raw and rendered alike. A nil list does not check.
	openBaoDeployments []openBaoDeployment
	// inputIdentity, when non-nil, holds the lab's one shared input age
	// identity: the Deployments it names must read that identity — the
	// runtime publishes the recipient and the gateway opens the files the
	// app encrypted to it, so a worker that quietly fell back to its own
	// ephemeral identity would leave every encrypted input unopenable at
	// the other. A nil value does not check.
	inputIdentity *inputIdentityRules
	// requiredDeployments, when non-empty, is the namespace's exact
	// Deployment inventory: no Deployment outside it may ship, raw or
	// rendered, and the rendered stream must carry every name in it, none
	// missing. The login rules above only bind a Deployment while it
	// keeps its name — a rename walks the whole login out of the audit —
	// so the inventory itself, not just the login shape, is guarded. A nil
	// list does not check.
	requiredDeployments []string
	// apphostDeployment enables the single-binary apphost lab's process and
	// container hardening checks. It is deliberately separate from the
	// runtime's OpenBao rules: apphost has no Kubernetes credentials at all.
	apphostDeployment bool
}

// serviceRules holds a namespace's Service invariants. A nil *serviceRules in
// the policy leaves every Service check off, so the sandboxd set keeps
// exactly its historical audit.
type serviceRules struct {
	// loadBalancerName is the only Service name the set may ship with
	// spec.type LoadBalancer; every other Service stays cluster-internal.
	loadBalancerName string
	// loadBalancerAddress is the exact lbipam.cilium.io/ips value the
	// rendered loadBalancerName Service must carry when known. An empty value
	// requires a non-empty claim; the apphost lab uses that form while its
	// homelab address is still the separately refused TBD-homelab placeholder.
	loadBalancerAddress string
	// loadBalancerPorts, when non-nil, is the complete public port → targetPort
	// mapping. It keeps admin and health listeners off the LoadBalancer even
	// when a mutation hides one behind the public port number instead of adding
	// a second port entry.
	loadBalancerPorts map[int]int
}

// openBaoDeployment names one Deployment the policy holds to the lab's
// OpenBao login: the ServiceAccount its pods must run under and the exact
// Kubernetes auth role they must claim. The rest of the login shape is the
// lab-wide invariant auditOpenBaoLogin checks.
type openBaoDeployment struct {
	name           string
	serviceAccount string
	role           string
}

// inputIdentityRules holds the positive input-identity audit: the
// Deployments that must share one age identity, the only Secret it may be
// staged from, and the env variable plus the exact file path each of their
// main containers must set. The identity — not per-process ephemerals — is
// what opens the lab's encrypted inputs, so every listed Deployment reads
// the same Secret at the same staged path.
type inputIdentityRules struct {
	// deployments are the Deployments that must read the shared identity.
	deployments []string
	// secretName is the only Secret the identity may be staged from.
	secretName string
	// envName is the env variable that names the identity file.
	envName string
	// path is the exact file every listed Deployment's env variable must
	// name, so the runtime and the gateway read one identity, never two.
	path string
}

// labPolicies is the namespace allow-list: the kustomization of every lab
// manifest set must name one of these namespaces, and each namespace carries
// its own policy. Adding a namespace here is a reviewed act, never a manifest
// change.
var labPolicies = map[string]labPolicy{
	"sandboxd-lab": {
		// The existing lab: its product manifest ships the Namespace object,
		// and its reference inventory (including the Flux-owned
		// openobserve-otlp Secret) is not constrained here. Its allowed kinds
		// are exactly the historical set the single-namespace guard allowed —
		// no Deployment and no ServiceAccount — however the newer lab's
		// policy is configured.
		allowNamespaceObject: true,
		namespacedKinds: []string{
			"ConfigMap", "DaemonSet", "Job", "Service", "StatefulSet",
		},
	},
	"agent-runtime-lab": {
		// The namespace is created and owned by homelab Flux: no Namespace
		// object may ship. Exactly the ServiceAccounts named below are created
		// by this set; Secrets and ConfigMaps outside its own inventory — in
		// particular the other lab's Secrets — are never referenceable, and
		// no credential shortcut variable may appear anywhere.
		allowNamespaceObject: false,
		namespacedKinds: []string{
			"ConfigMap", "DaemonSet", "Deployment", "Job", "Service", "ServiceAccount", "StatefulSet",
		},
		serviceAccounts: []string{"runtime", "toolgw", "apigw"},
		referenceableSecrets: map[string]bool{
			// The homelab-owned S3 Secret of the lab test app.
			"agent-runtime-lab-s3": true,
			// Generated by scripts/lab-runtime-deploy.sh.
			"apigw-tls":               true,
			"caller-keys-apigw":       true,
			"caller-keys-bridge":      true,
			"caller-keys-runtime":     true,
			"caller-registry":         true,
			"input-age-identity":      true,
			"lab-app-client":          true,
			"lab-operator-client":     true,
			"lab-pins":                true,
			"litellm-config":          true,
			"nats-accounts":           true,
			"nats-ca":                 true,
			"restate-identity":        true,
			"restate-identity-public": true,
			"tool-signing-key":        true,
		},
		referenceableConfigMaps: map[string]bool{
			// The homelab-owned OpenBao CA.
			"openbao-ca": true,
			// This set's own generator output.
			"issuers":        true,
			"operators":      true,
			"skills":         true,
			"tool-providers": true,
		},
		// The Flux-owned OTLP credential Secret (endpoint + auth headers):
		// consumed through envFrom on runtime, apigw and toolsd, and never
		// created, patched or mounted by this set.
		envOnlySecrets:    map[string]bool{"openobserve-otlp": true},
		forbiddenSettings: []string{"OPENBAO_TOKEN", "DEV_AUTH"},
		// The lab's Service rules: apigw — the public Connect gateway — is
		// the only LoadBalancer, and its rendered form must claim exactly
		// the PN55's Cilium LB-IPAM address. NodePort Services and the
		// deprecated spec.loadBalancerIP are refused outright, in the raw
		// files and the rendered stream alike.
		services: &serviceRules{
			loadBalancerName:    "apigw",
			loadBalancerAddress: "192.168.10.253",
		},
		// The set ships exactly these three Deployments — the two OpenBao
		// workers and toolsd — and nothing may add a fourth, rename one out
		// of the audited set, or drop one: the rendered stream must carry
		// all three, and the raw files may ship none outside them.
		requiredDeployments: []string{"runtime", "apigw", "toolsd"},
		// Both worker Deployments log into OpenBao with their own
		// Kubernetes identity: their own ServiceAccount and role, and the
		// projected, expiring token as the only credential.
		openBaoDeployments: []openBaoDeployment{
			{name: "runtime", serviceAccount: "runtime", role: "ar-runtime"},
			{name: "apigw", serviceAccount: "apigw", role: "ar-apigw"},
		},
		// The lab's one shared input age identity: the runtime publishes
		// the recipient at /.well-known/age-recipient and the gateway
		// opens the inputs the app encrypted to it, so both workers must
		// read the same Secret at the same staged path — two identities
		// would leave every encrypted input unopenable at one of them.
		inputIdentity: &inputIdentityRules{
			deployments: []string{"runtime", "apigw"},
			secretName:  "input-age-identity",
			envName:     "INPUT_AGE_IDENTITY_FILE",
			path:        "/etc/agent-runtime/keys/input-age-identity.key",
		},
	},
	"apphost-lab": {
		// Homelab Flux owns the namespace and the four shared Secrets. This
		// kit creates only apphost's own ServiceAccount, configuration,
		// Services, Deployment and default-deny NetworkPolicy; in particular
		// it never creates a Secret or any RBAC object.
		allowNamespaceObject: false,
		namespacedKinds: []string{
			"ConfigMap", "Deployment", "NetworkPolicy", "Service", "ServiceAccount",
		},
		serviceAccounts: []string{"apphost"},
		referenceableSecrets: map[string]bool{
			// Homelab-owned, existence-checked but never read by the deploy.
			"apphost-lab-pg":  true,
			"apphost-lab-s3":  true,
			"apphost-hdm-tls": true,
			// Generated once and preserved by scripts/lab-apphost-deploy.sh.
			"apphost-lab-page-key":  true,
			"apphost-lab-admin-tls": true,
		},
		referenceableConfigMaps: map[string]bool{
			"apphost-apps":   true,
			"apphost-admins": true,
			"apphost-s3":     true,
		},
		envOnlySecrets: map[string]bool{"openobserve-otlp": true},
		forbiddenSettings: []string{
			"TBD-homelab",
			"@APPHOST_LAB_ADMIN_CLIENT_CERT_SHA256@",
		},
		services: &serviceRules{
			loadBalancerName:    "apphost",
			loadBalancerAddress: "192.168.10.254",
			loadBalancerPorts:   map[int]int{443: 8443},
		},
		requiredDeployments: []string{"apphost"},
		apphostDeployment:   true,
	},
}

// kindAllowed reports whether the policy's namespace may ship an object of
// this kind, besides the namespace object itself.
func (p labPolicy) kindAllowed(kind string) bool {
	for _, allowed := range p.namespacedKinds {
		if kind == allowed {
			return true
		}
	}
	return false
}

// digestPinRE is the suffix every lab image reference must end with: an exact
// sha256 digest, 64 lowercase hex digits.
var digestPinRE = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// lbIPAMIPsAnnotation is the annotation Cilium's LB-IPAM assigns a Service
// its LoadBalancer address with: the PN55's labs claim their addresses
// through it, never through the deprecated spec.loadBalancerIP field.
const lbIPAMIPsAnnotation = "lbipam.cilium.io/ips"

// The lab-wide OpenBao login shape, shared by every Deployment the
// agent-runtime-lab policy lists: Kubernetes auth against the homelab OpenBao
// through the pn55 mount, and the workspace envelope's DEKs under the
// ar-transit mount. The address and the CA cert come from the deployment's
// env; the credential is the pod's own projected, expiring ServiceAccount
// token — never a committed one, which the forbidden settings already refuse.
const (
	openBaoAuthMethod      = "kubernetes"
	openBaoKubernetesMount = "kubernetes-pn55"
	openBaoTransitMount    = "ar-transit"
)

// checkManifest audits the rendered manifest stream in renderedPath together
// with the raw manifests its kustomization lists in manifestDir. The
// kustomization must name a namespace on the lab allow-list, and every object
// — raw and rendered — is held to that namespace's policy: the approved
// namespaced kinds, no shipped Namespace object where the homelab owns the
// namespace, only the approved ServiceAccount names, references only to the
// set's own Secrets and ConfigMaps, no forbidden credential setting, the
// Service rules the policy configures (no deprecated spec.loadBalancerIP, no
// NodePort, only the named LoadBalancer, and its exact rendered address
// claim), the exact Deployment inventory the policy requires (no Deployment
// outside it, raw or rendered; every required name present in the rendered
// stream), the OpenBao login every listed Deployment must carry, the shared
// input age identity every listed Deployment must read, no floating :latest
// tag, and every rendered image pinned to an exact sha256 digest.
// Violations are returned one per line in a single error; a missing or
// malformed input is a hard error instead. It returns nil only when every
// invariant holds.
func checkManifest(renderedPath, manifestDir string) error {
	var g guard

	ns, err := kustomizationNamespace(manifestDir)
	if err != nil {
		return err
	}
	policy, allowedNamespace := labPolicies[ns]
	if !allowedNamespace {
		g.fail("the kustomization in %s names a namespace that is not on the lab namespace allow-list", manifestDir)
	}

	rendered, err := loadDocuments(renderedPath)
	if err != nil {
		return err
	}
	auditNamespaces(&g, rendered, "rendered", ns, policy)

	resources, err := kustomizationResources(manifestDir)
	if err != nil {
		return err
	}
	for _, entry := range resources {
		resource, isString := entry.(string)
		if !isString || !safeResourcePath(resource) {
			g.fail("kustomization resource %v is not a raw YAML file", entry)
			continue
		}
		raw := path.Join(manifestDir, resource)
		// #nosec G304 G703 -- resource passed safeResourcePath (no absolute or parent components) and manifestDir is the committed lab directory.
		info, statErr := os.Stat(raw)
		if statErr != nil || !info.Mode().IsRegular() {
			g.fail("kustomization resource %s is not a raw YAML file", resource)
			continue
		}
		objects, loadErr := loadDocuments(raw)
		if loadErr != nil {
			return loadErr
		}
		auditNamespaces(&g, objects, resource, ns, policy)
		auditPolicyObjects(&g, objects, resource, ns, policy)
		auditLatestTags(&g, objects, resource)
	}

	auditPolicyObjects(&g, rendered, "rendered", ns, policy)
	auditLoadBalancerClaim(&g, rendered, ns, policy)
	auditRequiredDeployments(&g, rendered, ns, policy)
	auditInitContainers(&g, rendered)
	auditImages(&g, rendered)
	return g.err()
}

// kustomizationDoc reads the manifest directory's kustomization as a mapping.
// Its shape errors are hard errors, reported with the file they happened in.
func kustomizationDoc(manifestDir string) (map[string]any, error) {
	file := path.Join(manifestDir, "kustomization.yaml")
	// #nosec G304 G703 -- manifestDir is the committed lab directory the scripts test passes, joined with a fixed file name.
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	dec := yaml.NewDecoder(bytes.NewReader(data))
	var doc any
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("parse %s: %w", file, err)
	}
	kustomization, ok := doc.(map[string]any)
	if !ok {
		return nil, fmt.Errorf("parse %s: not a mapping", file)
	}
	return kustomization, nil
}

// kustomizationNamespace returns the namespace the manifest directory's
// kustomization names, empty when the field is absent: every lab set declares
// one, and the policy table is keyed by it.
func kustomizationNamespace(manifestDir string) (string, error) {
	kustomization, err := kustomizationDoc(manifestDir)
	if err != nil {
		return "", err
	}
	return scalarString(kustomization["namespace"]), nil
}

// kustomizationResources returns the resources the manifest directory's
// kustomization lists, in order. Entries are returned unvalidated; the caller
// audits each one.
func kustomizationResources(manifestDir string) ([]any, error) {
	kustomization, err := kustomizationDoc(manifestDir)
	if err != nil {
		return nil, err
	}
	switch resources := kustomization["resources"].(type) {
	case nil:
		return nil, nil
	case []any:
		return resources, nil
	default:
		return nil, fmt.Errorf("parse %s: resources is not a list", path.Join(manifestDir, "kustomization.yaml"))
	}
}

// safeResourcePath reports whether resource stays inside the manifest
// directory: a non-empty relative path without parent-directory components.
// A traversal in resources would point the raw-manifest audit at files it was
// never meant to read, so it is rejected outright.
func safeResourcePath(resource string) bool {
	if resource == "" || path.IsAbs(resource) {
		return false
	}
	cleaned := path.Clean(resource)
	if cleaned == "." || cleaned == ".." {
		return false
	}
	return !strings.HasPrefix(cleaned, "../")
}

// loadDocuments reads every YAML document in file and keeps the objects the
// manifest audit is about: mappings that carry a kind. Empty documents and
// other node shapes are ignored.
func loadDocuments(file string) ([]map[string]any, error) {
	// #nosec G304 G703 -- file is the render output the scripts test names, or a resource path that passed safeResourcePath.
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", file, err)
	}
	var objects []map[string]any
	dec := yaml.NewDecoder(bytes.NewReader(data))
	for {
		var doc any
		if err := dec.Decode(&doc); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, fmt.Errorf("parse %s: %w", file, err)
		}
		object, ok := doc.(map[string]any)
		if !ok || kindless(object) {
			continue
		}
		objects = append(objects, object)
	}
	return objects, nil
}

// kindless reports whether a mapping carries no usable kind: absent, null or
// false, the values that count as "no kind" here.
func kindless(object map[string]any) bool {
	kind, present := object["kind"]
	return !present || kind == nil || kind == false
}

// auditNamespaces checks that every object in objects names the lab namespace
// and nothing else: where the policy allows a shipped Namespace object it must
// carry the namespace's exact name, and where the homelab owns the namespace no
// Namespace object may ship at all; every other object must be one of the
// policy's approved namespaced kinds pinned to the namespace, in the raw files
// and in the rendered stream alike. source prefixes each violation with where
// the object was read from.
func auditNamespaces(g *guard, objects []map[string]any, source, ns string, policy labPolicy) {
	for _, object := range objects {
		kind := scalarString(object["kind"])
		label := source + ": " + kind + "/" + objectName(object)
		switch {
		case kind == "Namespace":
			if !policy.allowNamespaceObject {
				g.fail("%s must not be shipped: the %s namespace is owned by the homelab", label, ns)
			}
			if objectName(object) != ns {
				g.fail("%s must name %s", label, ns)
			}
		case !policy.kindAllowed(kind):
			g.fail("%s is not an approved namespaced object", label)
		default:
			if namespace := namespaceOf(object); namespace != ns {
				// No found value is echoed: an object may name any
				// namespace, and the violation states only the one
				// every shipped object must pin.
				g.fail("%s has a namespace other than %s, which the raw and rendered forms must both pin", label, ns)
			}
		}
	}
}

// auditPolicyObjects applies the namespace's policy to one source's objects:
// the approved ServiceAccount names, the Secret and ConfigMap reference
// allow-lists, the forbidden credential settings, the Service shapes the
// policy refuses, the Deployment inventory it requires, the OpenBao login
// and the shared input age identity the policy's listed Deployments must
// carry. A policy that does not configure a check leaves that check off, so
// the sandboxd set keeps exactly its historical behavior.
func auditPolicyObjects(g *guard, objects []map[string]any, source, ns string, policy labPolicy) {
	for _, object := range objects {
		auditServiceAccount(g, object, source, ns, policy)
		auditApphostServiceAccount(g, object, source, policy)
		auditReferences(g, object, ns, policy)
		auditForbiddenSettings(g, object, policy)
		auditService(g, object, source, ns, policy)
		auditDeploymentName(g, object, source, ns, policy)
		auditOpenBaoLogin(g, object, source, ns, policy)
		auditInputIdentity(g, object, source, ns, policy)
		auditRestrictedApphostPods(g, object, source, policy)
		auditApphostS3Config(g, object, source, policy)
		auditApphostDeployment(g, object, source, policy)
	}
}

// auditServiceAccount refuses a ServiceAccount object outside the namespace's
// fixed pair: the set creates exactly the identities named there.
func auditServiceAccount(g *guard, object map[string]any, source, ns string, policy labPolicy) {
	if scalarString(object["kind"]) != "ServiceAccount" || policy.serviceAccounts == nil {
		return
	}
	name := objectName(object)
	for _, allowed := range policy.serviceAccounts {
		if name == allowed {
			return
		}
	}
	g.fail("%s: ServiceAccount/%s is not one of the %s service accounts %s",
		source, name, ns, strings.Join(policy.serviceAccounts, ", "))
}

// auditApphostServiceAccount keeps apphost's only identity credential-free:
// unlike the runtime workloads it has no OpenBao login and needs no token.
func auditApphostServiceAccount(g *guard, object map[string]any, source string, policy labPolicy) {
	if !policy.apphostDeployment || scalarString(object["kind"]) != "ServiceAccount" || objectName(object) != "apphost" {
		return
	}
	if object["automountServiceAccountToken"] != false {
		g.fail("%s: ServiceAccount/apphost automountServiceAccountToken must be false", source)
	}
}

// auditService refuses the Service shapes the policy never allows, in the
// raw files and the rendered stream alike: a Service that claims a fixed
// address through the deprecated spec.loadBalancerIP field, a NodePort
// Service, and a LoadBalancer Service outside the policy's named one.
func auditService(g *guard, object map[string]any, source, ns string, policy labPolicy) {
	if policy.services == nil || scalarString(object["kind"]) != "Service" {
		return
	}
	name := objectName(object)
	label := source + ": Service/" + name
	spec, _ := object["spec"].(map[string]any)
	if loadBalancerIP := spec["loadBalancerIP"]; loadBalancerIP != nil {
		g.fail("%s sets the deprecated spec.loadBalancerIP; the %s policy allows a LoadBalancer address only through the %s annotation",
			label, ns, lbIPAMIPsAnnotation)
	}
	switch serviceType := scalarString(spec["type"]); serviceType {
	case "NodePort":
		g.fail("%s is of type NodePort, which the %s policy refuses", label, ns)
	case "LoadBalancer":
		if name != policy.services.loadBalancerName {
			g.fail("%s is a LoadBalancer Service, but only Service/%s may be one in %s",
				label, policy.services.loadBalancerName, ns)
		} else if !loadBalancerPortsMatch(spec, policy.services.loadBalancerPorts) {
			g.fail("%s: LoadBalancer Service/%s exposes a port outside the %s public HTTPS mapping", source, name, ns)
		}
	}
}

// loadBalancerPortsMatch compares the complete port and targetPort mapping;
// a nil rule leaves older lab policies' port behavior unchanged.
func loadBalancerPortsMatch(spec map[string]any, expected map[int]int) bool {
	if expected == nil {
		return true
	}
	ports, _ := spec["ports"].([]any)
	if len(ports) != len(expected) {
		return false
	}
	for _, item := range ports {
		port, _ := item.(map[string]any)
		public, publicOK := port["port"].(int)
		target, targetOK := expected[public]
		if !publicOK || !targetOK || port["targetPort"] != target {
			return false
		}
	}
	return true
}

// auditLoadBalancerClaim holds the rendered stream to the positive half of
// the Service rules: the policy's LoadBalancer Service must actually ship,
// as a LoadBalancer, and it must claim exactly the policy's address through
// the Cilium LB-IPAM annotation. The raw files never carry the claim — the
// kustomize patch that adds it is not a raw resource — so only the rendered
// stream can be held to it.
func auditLoadBalancerClaim(g *guard, rendered []map[string]any, ns string, policy labPolicy) {
	if policy.services == nil {
		return
	}
	for _, object := range rendered {
		if scalarString(object["kind"]) != "Service" || objectName(object) != policy.services.loadBalancerName {
			continue
		}
		label := "rendered: Service/" + policy.services.loadBalancerName
		spec, _ := object["spec"].(map[string]any)
		if scalarString(spec["type"]) != "LoadBalancer" {
			g.fail("%s is not a LoadBalancer Service, but the %s policy requires the public gateway to stay one", label, ns)
			return
		}
		claim := scalarString(metadataAnnotations(object)[lbIPAMIPsAnnotation])
		if policy.services.loadBalancerAddress == "" {
			if claim == "" {
				g.fail("%s does not claim a LoadBalancer address through the %s annotation", label, lbIPAMIPsAnnotation)
			}
			return
		}
		if claim != policy.services.loadBalancerAddress {
			g.fail("%s does not claim the address %s through the %s annotation",
				label, strconv.Quote(policy.services.loadBalancerAddress), lbIPAMIPsAnnotation)
		}
		return
	}
	g.fail("the rendered stream ships no Service/%s, but the %s policy requires the lab's public LoadBalancer gateway",
		policy.services.loadBalancerName, ns)
}

// auditDeploymentName holds every Deployment to the policy's required
// inventory: where a namespace names one, a Deployment outside it may not
// ship, in the raw files or in the rendered stream. A listed Deployment's
// OpenBao login rules only bind while the Deployment keeps its name — a
// rename walks the whole login out of that audit — so refusing unknown
// Deployment names is what makes a rename impossible to deploy, whatever
// identity or role the renamed object carries.
func auditDeploymentName(g *guard, object map[string]any, source, ns string, policy labPolicy) {
	if len(policy.requiredDeployments) == 0 || scalarString(object["kind"]) != "Deployment" {
		return
	}
	name := objectName(object)
	for _, allowed := range policy.requiredDeployments {
		if name == allowed {
			return
		}
	}
	g.fail("%s: Deployment/%s is not one of the %s Deployments %s",
		source, name, ns, strings.Join(policy.requiredDeployments, ", "))
}

// auditRequiredDeployments holds the rendered stream to the positive half of
// the Deployment inventory: every Deployment the policy requires must
// actually ship. The raw files are held to the name check alone — the
// rendered stream is what deploys, so a raw file the kustomization drops
// never reaches the cluster and only the rendered stream can prove the
// lab's full Deployment set arrived.
func auditRequiredDeployments(g *guard, rendered []map[string]any, ns string, policy labPolicy) {
	if len(policy.requiredDeployments) == 0 {
		return
	}
	shipped := map[string]bool{}
	for _, object := range rendered {
		if scalarString(object["kind"]) == "Deployment" {
			shipped[objectName(object)] = true
		}
	}
	for _, required := range policy.requiredDeployments {
		if !shipped[required] {
			g.fail("the rendered stream ships no Deployment/%s, but the %s policy requires it", required, ns)
		}
	}
}

// auditRestrictedApphostPods applies the apphost-lab namespace's enforced
// restricted PodSecurity baseline to every pod template, including smoke Jobs
// and init containers. The same checks run on raw and rendered objects.
func auditRestrictedApphostPods(g *guard, object map[string]any, source string, policy labPolicy) {
	if !policy.apphostDeployment {
		return
	}
	pod := podSpec(object)
	if pod == nil {
		return
	}
	label := source + ": " + scalarString(object["kind"]) + "/" + objectName(object)
	for _, name := range []string{"hostNetwork", "hostPID", "hostIPC"} {
		if pod[name] == true {
			g.fail("%s %s must not be true", label, name)
		}
	}
	podSecurity, _ := pod["securityContext"].(map[string]any)
	if podSecurity["runAsNonRoot"] != true {
		g.fail("%s runAsNonRoot must be true", label)
	}
	seccomp, _ := podSecurity["seccompProfile"].(map[string]any)
	if scalarString(seccomp["type"]) != "RuntimeDefault" {
		g.fail("%s seccompProfile.type must be RuntimeDefault", label)
	}
	volumes, _ := pod["volumes"].([]any)
	for _, item := range volumes {
		volume, ok := item.(map[string]any)
		if ok && volume["hostPath"] != nil {
			g.fail("%s volume/%s uses forbidden hostPath", label, scalarString(volume["name"]))
		}
	}
	for _, group := range [...]string{"initContainers", "containers", "ephemeralContainers"} {
		containers, _ := pod[group].([]any)
		for _, entry := range containers {
			container, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			containerLabel := label + " container/" + scalarString(container["name"])
			security, _ := container["securityContext"].(map[string]any)
			if security["runAsNonRoot"] == false {
				g.fail("%s runAsNonRoot must not be false", containerLabel)
			}
			if rawSeccomp, present := security["seccompProfile"]; present {
				seccomp, _ := rawSeccomp.(map[string]any)
				if scalarString(seccomp["type"]) != "RuntimeDefault" {
					g.fail("%s seccompProfile.type must be RuntimeDefault", containerLabel)
				}
			}
			if security["privileged"] == true {
				g.fail("%s privileged must not be true", containerLabel)
			}
			if security["allowPrivilegeEscalation"] != false {
				g.fail("%s allowPrivilegeEscalation must be false", containerLabel)
			}
			capabilities, _ := security["capabilities"].(map[string]any)
			if !dropsAllCapabilities(capabilities) || addsCapabilities(capabilities["add"]) {
				g.fail("%s must drop ALL capabilities", containerLabel)
			}
			ports, _ := container["ports"].([]any)
			for _, item := range ports {
				port, ok := item.(map[string]any)
				if !ok {
					continue
				}
				if hostPort, present := port["hostPort"]; present && hostPort != 0 {
					g.fail("%s port/%s uses forbidden hostPort", containerLabel, scalarString(port["name"]))
				}
			}
		}
	}
}

// auditApphostS3Config pins the lab's host-only TLS endpoint and bucket
// settings. Violations never echo the configured endpoint or bucket found.
func auditApphostS3Config(g *guard, object map[string]any, source string, policy labPolicy) {
	if !policy.apphostDeployment || scalarString(object["kind"]) != "ConfigMap" || objectName(object) != "apphost-s3" {
		return
	}
	label := source + ": ConfigMap/apphost-s3"
	data, _ := object["data"].(map[string]any)
	if scalarString(data["APPHOST_S3_ENDPOINT"]) != "s3.home.laenen.ai" {
		g.fail("%s APPHOST_S3_ENDPOINT must be the lab's host-only TLS endpoint", label)
	}
	if scalarString(data["APPHOST_S3_BUCKET"]) != "apphost-lab" {
		g.fail("%s APPHOST_S3_BUCKET is not the apphost-lab bucket", label)
	}
	if scalarString(data["APPHOST_S3_REGION"]) != "us-east-1" {
		g.fail("%s APPHOST_S3_REGION must be us-east-1", label)
	}
}

// auditApphostDeployment enforces the apphost lab's complete process boundary.
// The checks are positive rather than merely prohibitive: deleting a security
// setting, probe, resource bound or process-mode setting must fail closed just as
// replacing it with an unsafe value does.
func auditApphostDeployment(g *guard, object map[string]any, source string, policy labPolicy) {
	if !policy.apphostDeployment || scalarString(object["kind"]) != "Deployment" || objectName(object) != "apphost" {
		return
	}
	label := source + ": Deployment/apphost"
	spec, _ := object["spec"].(map[string]any)
	if spec["replicas"] != 1 {
		g.fail("%s replicas must be 1", label)
	}
	pod := podSpec(object)
	if pod == nil {
		g.fail("%s ships no pod spec", label)
		return
	}
	if scalarString(pod["serviceAccountName"]) != "apphost" {
		g.fail("%s serviceAccountName must be apphost", label)
	}
	if pod["automountServiceAccountToken"] != false {
		g.fail("%s automountServiceAccountToken must be false", label)
	}
	grace, graceOK := pod["terminationGracePeriodSeconds"].(int)
	if !graceOK || grace < 15 {
		g.fail("%s terminationGracePeriodSeconds must be at least 15", label)
	}
	podSecurity, _ := pod["securityContext"].(map[string]any)
	if podSecurity["runAsNonRoot"] != true {
		g.fail("%s runAsNonRoot must be true", label)
	}
	seccomp, _ := podSecurity["seccompProfile"].(map[string]any)
	if scalarString(seccomp["type"]) != "RuntimeDefault" {
		g.fail("%s seccompProfile.type must be RuntimeDefault", label)
	}

	containers, _ := pod["containers"].([]any)
	var main map[string]any
	for _, entry := range containers {
		container, _ := entry.(map[string]any)
		if scalarString(container["name"]) == "apphost" {
			main = container
			break
		}
	}
	if main == nil {
		g.fail("%s ships no container named apphost", label)
		return
	}
	containerLabel := label + " container/apphost"
	args, _ := main["args"].([]any)
	if len(args) != 2 || args[0] != "serve" || args[1] != "--dev-lab" {
		g.fail("%s args must be exactly serve --dev-lab", containerLabel)
	}
	security, _ := main["securityContext"].(map[string]any)
	if security["allowPrivilegeEscalation"] != false {
		g.fail("%s allowPrivilegeEscalation must be false", containerLabel)
	}
	if security["readOnlyRootFilesystem"] != true {
		g.fail("%s readOnlyRootFilesystem must be true", containerLabel)
	}
	capabilities, _ := security["capabilities"].(map[string]any)
	if !dropsAllCapabilities(capabilities) || addsCapabilities(capabilities["add"]) {
		g.fail("%s must drop ALL capabilities", containerLabel)
	}
	if !resourceBoundsPresent(main) {
		g.fail("%s must set CPU and memory requests and limits", containerLabel)
	}
	env := containerEnv(main)
	for _, name := range []string{"APPHOST_PRODUCTION", "APPHOST_S3_INSECURE"} {
		if containerHasEnv(main, name) && env[name] != "false" {
			g.fail("%s %s must be absent or false", containerLabel, name)
		}
	}
	if env["PGSSLROOTCERT"] != "/etc/apphost/postgres/ca.crt" {
		g.fail("%s PGSSLROOTCERT must be /etc/apphost/postgres/ca.crt", containerLabel)
	}
	for _, name := range []string{"APPHOST_PAGE_TOKEN_KEY_FILE", "APPHOST_ADMIN_TLS_CERT_FILE", "APPHOST_ADMIN_TLS_KEY_FILE"} {
		if env[name] == "" {
			g.fail("%s %s must be set", containerLabel, name)
		}
	}
	if env["APPHOST_HEALTH_LISTEN"] != "$(POD_IP):9090" {
		g.fail("%s APPHOST_HEALTH_LISTEN must be $(POD_IP):9090", containerLabel)
	}
	if !healthProbeMatches(main, "readinessProbe", "/readyz") {
		g.fail("%s readiness probe must use /readyz on the health port", containerLabel)
	}
	if !healthProbeMatches(main, "livenessProbe", "/healthz") {
		g.fail("%s liveness probe must use /healthz on the health port", containerLabel)
	}
}

// resourceBoundsRequire all four ordinary apphost resource values. Their exact
// lab sizing is tunable; silently dropping one is not.
func resourceBoundsPresent(container map[string]any) bool {
	resources, _ := container["resources"].(map[string]any)
	for _, group := range []string{"requests", "limits"} {
		bounds, _ := resources[group].(map[string]any)
		for _, name := range []string{"cpu", "memory"} {
			if scalarString(bounds[name]) == "" {
				return false
			}
		}
	}
	return true
}

// healthProbeMatches accepts either the named health port or its number, the
// two equivalent ways a kubelet probe can address port 9090.
func healthProbeMatches(container map[string]any, name, path string) bool {
	probe, _ := container[name].(map[string]any)
	get, _ := probe["httpGet"].(map[string]any)
	if scalarString(get["path"]) != path {
		return false
	}
	return get["port"] == "health" || get["port"] == 9090
}

// auditOpenBaoLogin holds every Deployment the policy lists to the lab's
// OpenBao login shape: it must run under its own ServiceAccount, carry the
// Kubernetes auth settings with its own role in its own main container —
// the container named after the Deployment — and mount a projected
// ServiceAccount token that expires. The login is audited on that one
// container alone, never on a merge across containers: a sidecar's settings
// must never stand in for the main container's login, and R0 refuses any
// additional non-init container in these pods outright. A listed Deployment
// missing any piece of the login fails, in the raw files and the rendered
// stream alike — a guard that only forbade the token could not tell a login
// that drifted from one that was never wired up at all.
func auditOpenBaoLogin(g *guard, object map[string]any, source, ns string, policy labPolicy) {
	if len(policy.openBaoDeployments) == 0 || scalarString(object["kind"]) != "Deployment" {
		return
	}
	name := objectName(object)
	var login openBaoDeployment
	listed := false
	for _, entry := range policy.openBaoDeployments {
		if entry.name == name {
			login, listed = entry, true
			break
		}
	}
	if !listed {
		return
	}
	label := source + ": Deployment/" + name
	spec := podSpec(object)
	if spec == nil {
		g.fail("%s ships no pod spec to hold the OpenBao login in", label)
		return
	}
	if account := scalarString(spec["serviceAccountName"]); account != login.serviceAccount {
		g.fail("%s runs under a serviceAccountName other than %s", label, strconv.Quote(login.serviceAccount))
	}
	var main map[string]any
	containers, _ := spec["containers"].([]any)
	for _, entry := range containers {
		container, ok := entry.(map[string]any)
		if !ok {
			continue
		}
		if scalarString(container["name"]) == name {
			main = container
			continue
		}
		g.fail("%s container/%s is an additional non-init container beside the login's main one; the %s policy refuses it in R0",
			label, scalarString(container["name"]), ns)
	}
	if main == nil {
		g.fail("%s ships no container named %s to hold the OpenBao login in", label, strconv.Quote(name))
		return
	}
	// The login's env is the main container's own: each setting below is
	// checked against that one container, and a violation names the object,
	// the container and the variable — never the value that was found, so a
	// credential pasted into one of these fields cannot reach the logs.
	containerLabel := label + " container/" + name
	env := containerEnv(main)
	for _, setting := range [...]struct{ name, value string }{
		{"OPENBAO_AUTH", openBaoAuthMethod},
		{"OPENBAO_K8S_MOUNT", openBaoKubernetesMount},
		{"OPENBAO_K8S_ROLE", login.role},
		{"OPENBAO_TRANSIT_MOUNT", openBaoTransitMount},
	} {
		if env[setting.name] != setting.value {
			g.fail("%s sets %s, want %s",
				containerLabel, setting.name, strconv.Quote(setting.value))
		}
	}
	for _, required := range []string{"OPENBAO_ADDR", "OPENBAO_CACERT"} {
		if env[required] == "" {
			g.fail("%s sets no %s; the OpenBao Kubernetes login requires it", containerLabel, required)
		}
	}
	if !mountsExpiringSAToken(spec) {
		g.fail("%s mounts no projected ServiceAccount token with an expirationSeconds; the OpenBao login needs the pod's own expiring credential", label)
	}
}

// auditInputIdentity holds every Deployment the policy lists to the lab's
// one shared input age identity: the container named after the Deployment —
// the one the OpenBao login audit also reads — must set the identity's env
// variable to the exact shared path, and the pod must mount the identity
// Secret as a volume, the plain form the stage init containers copy into the
// tmpfs the process reads. The runtime publishes the recipient at
// /.well-known/age-recipient and the gateway opens the inputs the app
// encrypted to it, so a worker that quietly fell back to its own ephemeral
// identity would break every input the other still opens: the audit is
// positive, and it binds the raw files and the rendered stream alike. The
// found value is never echoed — a violation names only what was required.
func auditInputIdentity(g *guard, object map[string]any, source, ns string, policy labPolicy) {
	if policy.inputIdentity == nil || scalarString(object["kind"]) != "Deployment" {
		return
	}
	name := objectName(object)
	listed := false
	for _, deployment := range policy.inputIdentity.deployments {
		if deployment == name {
			listed = true
			break
		}
	}
	if !listed {
		return
	}
	label := source + ": Deployment/" + name
	spec := podSpec(object)
	if spec == nil {
		g.fail("%s ships no pod spec to hold the input age identity in", label)
		return
	}
	// The env variable belongs to the long-running process alone, in the
	// one container named after the Deployment: the same single-container
	// rule the OpenBao login audit applies, so a sidecar's or an init
	// container's settings can never stand in for the worker's own.
	var main map[string]any
	containers, _ := spec["containers"].([]any)
	for _, entry := range containers {
		container, ok := entry.(map[string]any)
		if ok && scalarString(container["name"]) == name {
			main = container
			break
		}
	}
	if main != nil {
		containerLabel := label + " container/" + name
		env := containerEnv(main)
		switch {
		case env[policy.inputIdentity.envName] == "":
			g.fail("%s sets no %s; the %s policy requires the shared input age identity",
				containerLabel, policy.inputIdentity.envName, ns)
		case env[policy.inputIdentity.envName] != policy.inputIdentity.path:
			g.fail("%s sets %s, want %s",
				containerLabel, policy.inputIdentity.envName, strconv.Quote(policy.inputIdentity.path))
		}
	}
	if !mountsSecretVolume(spec, policy.inputIdentity.secretName) {
		g.fail("%s mounts no %s Secret volume; the shared input age identity must be staged from exactly that Secret",
			label, policy.inputIdentity.secretName)
	}
}

// mountsSecretVolume reports whether a pod spec mounts the named Secret as a
// plain secret volume: the form the stage init containers copy the identity
// from into the tmpfs the process reads.
func mountsSecretVolume(spec map[string]any, name string) bool {
	volumes, _ := spec["volumes"].([]any)
	for _, item := range volumes {
		volume, ok := item.(map[string]any)
		if !ok {
			continue
		}
		secret, _ := volume["secret"].(map[string]any)
		if scalarString(secret["secretName"]) == name {
			return true
		}
	}
	return false
}

// auditReferences checks every Secret and ConfigMap a pod template references
// — env values, envFrom blocks, volumes and their projected sources — against
// the policy's allow-lists, so a manifest can never reach an object outside
// its own inventory (in particular another namespace's Secrets). Ephemeral
// containers are audited exactly like the built-in ones: a debug sidecar can
// mount a foreign Secret as easily as an init container can. Violations name
// the referencing object, container and env var, never the name that was
// found: a reference name is as able to carry a pasted credential as a value
// is.
func auditReferences(g *guard, object map[string]any, ns string, policy labPolicy) {
	if policy.referenceableSecrets == nil && policy.referenceableConfigMaps == nil && policy.envOnlySecrets == nil {
		return
	}
	spec := podSpec(object)
	if spec == nil {
		return
	}
	base := scalarString(object["kind"]) + "/" + objectName(object)
	for _, group := range [...]string{"initContainers", "containers", "ephemeralContainers"} {
		containers, _ := spec[group].([]any)
		for _, entry := range containers {
			container, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			label := base + " container/" + scalarString(container["name"])
			env, _ := container["env"].([]any)
			for _, item := range env {
				entry, ok := item.(map[string]any)
				if !ok {
					continue
				}
				valueFrom, _ := entry["valueFrom"].(map[string]any)
				if valueFrom == nil {
					continue
				}
				envLabel := label + " env/" + scalarString(entry["name"])
				checkSecretRef(g, valueFrom["secretKeyRef"], policy, true, envLabel, ns)
				checkRefName(g, valueFrom["configMapKeyRef"], "ConfigMap",
					policy.referenceableConfigMaps, envLabel, ns)
			}
			envFrom, _ := container["envFrom"].([]any)
			for _, item := range envFrom {
				entry, ok := item.(map[string]any)
				if !ok {
					continue
				}
				checkSecretRef(g, entry["secretRef"], policy, true, label+" envFrom", ns)
				checkRefName(g, entry["configMapRef"], "ConfigMap",
					policy.referenceableConfigMaps, label+" envFrom", ns)
			}
		}
	}
	volumes, _ := spec["volumes"].([]any)
	for _, item := range volumes {
		volume, ok := item.(map[string]any)
		if !ok {
			continue
		}
		label := base + " volume/" + scalarString(volume["name"])
		secret, _ := volume["secret"].(map[string]any)
		if secret != nil {
			checkSecretName(g, scalarString(secret["secretName"]), policy, false, label, ns)
		}
		configMap, _ := volume["configMap"].(map[string]any)
		if configMap != nil {
			checkRefName(g, configMap, "ConfigMap",
				policy.referenceableConfigMaps, label, ns)
		}
		projected, _ := volume["projected"].(map[string]any)
		sources, _ := projected["sources"].([]any)
		for _, item := range sources {
			source, ok := item.(map[string]any)
			if !ok {
				continue
			}
			checkSecretRef(g, source["secret"], policy, false, label, ns)
			checkRefName(g, source["configMap"], "ConfigMap",
				policy.referenceableConfigMaps, label, ns)
		}
	}
}

// secretAllowed reports whether the policy permits a Secret name in the
// given form. Env and envFrom references may also name the policy's env-only
// Secrets; volumes and projected sources may not.
func (p labPolicy) secretAllowed(name string, asEnv bool) bool {
	if p.referenceableSecrets[name] {
		return true
	}
	return asEnv && p.envOnlySecrets[name]
}

// checkSecretRef checks one {name: ...} Secret reference; asEnv selects the
// env forms' wider allow-list. checkRefName stays the ConfigMap path.
func checkSecretRef(g *guard, ref any, policy labPolicy, asEnv bool, label, ns string) {
	reference, ok := ref.(map[string]any)
	if !ok {
		return
	}
	checkSecretName(g, scalarString(reference["name"]), policy, asEnv, label, ns)
}

// checkSecretName checks one Secret name against the policy's allow-lists.
// An env-only name reached as a volume or projected source gets its own
// message; a missing name fails closed: an unnamed reference is not
// referenceable. The name that was found is never echoed.
func checkSecretName(g *guard, name string, policy labPolicy, asEnv bool, label, ns string) {
	if policy.secretAllowed(name, asEnv) {
		return
	}
	if policy.envOnlySecrets[name] {
		g.fail("%s references an env-only Secret as a volume; the %s policy allows it only as an env reference", label, ns)
		return
	}
	g.fail("%s references a Secret that is not on the %s reference allow-list", label, ns)
}

// checkRefName checks one {name: ...} reference against the allow-list. A
// missing name fails closed: an unnamed reference is not referenceable, and
// the name that was found is never echoed.
func checkRefName(g *guard, ref any, kind string, allowed map[string]bool, label, ns string) {
	reference, ok := ref.(map[string]any)
	if !ok {
		return
	}
	name := scalarString(reference["name"])
	if !allowed[name] {
		g.fail("%s references a %s that is not on the %s reference allow-list", label, kind, ns)
	}
}

// auditForbiddenSettings walks every scalar in an object and refuses the
// policy's forbidden credential settings wherever they appear: as an env
// entry's name ("names"), inside any value ("embeds"). The offending value is
// never echoed back.
func auditForbiddenSettings(g *guard, object map[string]any, policy labPolicy) {
	if len(policy.forbiddenSettings) == 0 {
		return
	}
	base := scalarString(object["kind"]) + "/" + objectName(object)
	spec := podSpec(object)
	if spec != nil {
		for _, group := range [...]string{"initContainers", "containers"} {
			containers, _ := spec[group].([]any)
			for _, entry := range containers {
				container, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				label := base + " container/" + scalarString(container["name"])
				env, _ := container["env"].([]any)
				for _, item := range env {
					entry, ok := item.(map[string]any)
					if !ok {
						continue
					}
					auditSettingName(g, scalarString(entry["name"]), "names", label, policy)
					if value, ok := entry["value"].(string); ok {
						auditSettingName(g, value, "embeds", label, policy)
					}
				}
			}
		}
	}
	// Everything else in the object — including ConfigMap data — is walked as
	// plain scalars; a credential shortcut hidden anywhere is refused.
	walkStrings(object, func(value string) {
		auditSettingName(g, value, "embeds", base, policy)
	})
}

// auditSettingName reports value when it contains one of the policy's
// forbidden settings. verb is how value is carried ("names" for an env entry's
// name, "embeds" for anything inside a value).
func auditSettingName(g *guard, value, verb, label string, policy labPolicy) {
	for _, setting := range policy.forbiddenSettings {
		if strings.Contains(value, setting) {
			g.fail("%s %s the forbidden setting %s", label, verb, setting)
			return
		}
	}
}

// walkStrings visits every string scalar in a decoded YAML value.
func walkStrings(value any, fn func(string)) {
	switch typed := value.(type) {
	case string:
		fn(typed)
	case map[string]any:
		for _, child := range typed {
			walkStrings(child, fn)
		}
	case []any:
		for _, child := range typed {
			walkStrings(child, fn)
		}
	}
}

// auditLatestTags refuses a floating :latest image in a raw manifest,
// ephemeral containers included. The rendered stream has the stronger
// digest-pin rule; this keeps the committed files from ever carrying a tag
// that could silently float before a build.
func auditLatestTags(g *guard, objects []map[string]any, source string) {
	for _, object := range objects {
		spec := podSpec(object)
		if spec == nil {
			continue
		}
		for _, group := range [...]string{"initContainers", "containers", "ephemeralContainers"} {
			containers, _ := spec[group].([]any)
			for _, entry := range containers {
				container, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				image := scalarString(container["image"])
				if strings.HasSuffix(image, ":latest") {
					// The container is named; the image text itself is
					// a found value and is never echoed.
					g.fail("%s: %s/%s container/%s image uses the floating :latest tag",
						source, scalarString(object["kind"]), objectName(object),
						scalarString(container["name"]))
				}
			}
		}
	}
}

// auditInitContainers checks every rendered artifact-copy init container: the
// copies into a hostPath must stay unprivileged, must run as a non-root user
// or as the exact uid that owns the target path, must drop every capability
// and add none, and must see a read-only root filesystem.
func auditInitContainers(g *guard, objects []map[string]any) {
	for _, object := range objects {
		spec := podSpec(object)
		if spec == nil {
			continue
		}
		containers, _ := spec["initContainers"].([]any)
		for _, entry := range containers {
			container, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			label := scalarString(object["kind"]) + "/" + objectName(object) + " initContainer/" + scalarString(container["name"])
			security, _ := container["securityContext"].(map[string]any)
			if truthy(security["privileged"]) {
				g.fail("%s is privileged", label)
			}
			if security["runAsNonRoot"] != true && !isInteger(security["runAsUser"]) {
				g.fail("%s needs runAsNonRoot or the exact hostPath uid", label)
			}
			if security["allowPrivilegeEscalation"] != false {
				g.fail("%s allows privilege escalation", label)
			}
			capabilities, _ := security["capabilities"].(map[string]any)
			if !dropsAllCapabilities(capabilities) {
				g.fail("%s does not drop ALL capabilities", label)
			}
			if addsCapabilities(capabilities["add"]) {
				g.fail("%s adds capabilities to a file-copy step", label)
			}
			if security["readOnlyRootFilesystem"] != true {
				g.fail("%s root filesystem is writable", label)
			}
		}
	}
}

// auditImages requires every image in every rendered pod template, init and
// ephemeral containers included, to be pinned to an exact sha256 digest, so
// no lab object can ever run floating tag text.
func auditImages(g *guard, objects []map[string]any) {
	for _, object := range objects {
		spec := podSpec(object)
		if spec == nil {
			continue
		}
		for _, group := range [...]string{"initContainers", "containers", "ephemeralContainers"} {
			containers, _ := spec[group].([]any)
			for _, entry := range containers {
				container, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				image := scalarString(container["image"])
				if !digestPinRE.MatchString(image) {
					// The container is named; the image text itself
					// is a found value and is never echoed.
					g.fail("%s/%s %s/%s image is not digest-pinned",
						scalarString(object["kind"]), objectName(object), group, scalarString(container["name"]))
				}
			}
		}
	}
}

// podSpec returns a rendered object's pod spec, spec.template.spec, or nil
// when the object carries no pod template to audit.
func podSpec(object map[string]any) map[string]any {
	spec, _ := object["spec"].(map[string]any)
	if spec == nil {
		return nil
	}
	template, _ := spec["template"].(map[string]any)
	if template == nil {
		return nil
	}
	pod, _ := template["spec"].(map[string]any)
	return pod
}

// containerEnv collects one container's env entries as a name → value map.
// The OpenBao login belongs to the long-running process, and to the one
// container that runs it: the audit reads a single container's env, never a
// merge across containers, so a sidecar's settings can never stand in for
// the main container's login.
func containerEnv(container map[string]any) map[string]string {
	env := map[string]string{}
	items, _ := container["env"].([]any)
	for _, item := range items {
		setting, ok := item.(map[string]any)
		if !ok {
			continue
		}
		env[scalarString(setting["name"])] = scalarString(setting["value"])
	}
	return env
}

// containerHasEnv distinguishes an absent optional boolean from an explicitly
// empty value, which strconv does not interpret as false.
func containerHasEnv(container map[string]any, name string) bool {
	items, _ := container["env"].([]any)
	for _, item := range items {
		setting, ok := item.(map[string]any)
		if ok && scalarString(setting["name"]) == name {
			return true
		}
	}
	return false
}

// mountsExpiringSAToken reports whether a pod spec mounts a projected
// ServiceAccount token whose source sets expirationSeconds: the short-lived
// credential the OpenBao Kubernetes login reads.
func mountsExpiringSAToken(spec map[string]any) bool {
	volumes, _ := spec["volumes"].([]any)
	for _, item := range volumes {
		volume, ok := item.(map[string]any)
		if !ok {
			continue
		}
		projected, _ := volume["projected"].(map[string]any)
		sources, _ := projected["sources"].([]any)
		for _, entry := range sources {
			source, ok := entry.(map[string]any)
			if !ok {
				continue
			}
			token, _ := source["serviceAccountToken"].(map[string]any)
			if token["expirationSeconds"] != nil {
				return true
			}
		}
	}
	return false
}

// objectName returns an object's metadata.name, empty when absent.
func objectName(object map[string]any) string {
	metadata, _ := object["metadata"].(map[string]any)
	if metadata == nil {
		return ""
	}
	return scalarString(metadata["name"])
}

// namespaceOf returns the raw metadata.namespace value, nil when absent.
func namespaceOf(object map[string]any) any {
	metadata, _ := object["metadata"].(map[string]any)
	if metadata == nil {
		return nil
	}
	return metadata["namespace"]
}

// metadataAnnotations returns an object's metadata.annotations mapping, nil
// when the object carries none.
func metadataAnnotations(object map[string]any) map[string]any {
	metadata, _ := object["metadata"].(map[string]any)
	if metadata == nil {
		return nil
	}
	annotations, _ := metadata["annotations"].(map[string]any)
	return annotations
}

// truthy reports whether a YAML value counts as true in the guard's
// conditionals: everything except null and false.
func truthy(value any) bool {
	return value != nil && value != false
}

// isInteger reports whether value is an integer scalar, as the exact hostPath
// uid alternative demands; a float or a string never qualifies.
func isInteger(value any) bool {
	switch value.(type) {
	case int, int64, uint64:
		return true
	default:
		return false
	}
}

// dropsAllCapabilities reports whether the security context drops ALL.
func dropsAllCapabilities(capabilities map[string]any) bool {
	drops, _ := capabilities["drop"].([]any)
	for _, drop := range drops {
		if drop == "ALL" {
			return true
		}
	}
	return false
}

// scalarString renders a scalar the way the guard's messages always have:
// null as the empty string, other scalars through their plain string form.
func scalarString(value any) string {
	switch typed := value.(type) {
	case nil:
		return ""
	case string:
		return typed
	default:
		return fmt.Sprintf("%v", typed)
	}
}

// addsCapabilities matches Ruby's Array(x).empty? check it replaced: a
// missing or null add is empty, an empty list is empty, and any other
// value (a scalar such as "NET_RAW", a non-empty list, a map) adds one.
func addsCapabilities(add any) bool {
	switch v := add.(type) {
	case nil:
		return false
	case []any:
		return len(v) > 0
	default:
		return true
	}
}
