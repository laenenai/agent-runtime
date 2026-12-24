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

// labNamespace is the only namespace the whole lab procedure may touch.
const labNamespace = "sandboxd-lab"

// namespacedKinds are the object kinds that may appear in the lab manifests
// besides the namespace itself. Anything else is cluster-scoped or unknown,
// and the lab has no business creating it.
var namespacedKinds = map[string]bool{
	"ConfigMap":   true,
	"DaemonSet":   true,
	"Job":         true,
	"Service":     true,
	"StatefulSet": true,
}

// digestPinRE is the suffix every lab image reference must end with: an exact
// sha256 digest, 64 lowercase hex digits.
var digestPinRE = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// checkManifest audits the rendered manifest stream in renderedPath together
// with the raw manifests its kustomization lists in manifestDir. Violations
// are returned one per line in a single error; a missing or malformed input
// is a hard error instead. It returns nil only when every invariant holds.
func checkManifest(renderedPath, manifestDir string) error {
	var g guard

	rendered, err := loadDocuments(renderedPath)
	if err != nil {
		return err
	}
	auditNamespaces(&g, rendered, "rendered")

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
		auditNamespaces(&g, objects, resource)
	}

	auditInitContainers(&g, rendered)
	auditImages(&g, rendered)
	return g.err()
}

// kustomizationResources returns the resources the manifest directory's
// kustomization lists, in order. Entries are returned unvalidated; the caller
// audits each one.
func kustomizationResources(manifestDir string) ([]any, error) {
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
	switch resources := kustomization["resources"].(type) {
	case nil:
		return nil, nil
	case []any:
		return resources, nil
	default:
		return nil, fmt.Errorf("parse %s: resources is not a list", file)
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
// and nothing else: the Namespace object must carry its exact name, and every
// other object must be an approved namespaced kind pinned to the namespace, in
// the raw files and in the rendered stream alike. source prefixes each
// violation with where the object was read from.
func auditNamespaces(g *guard, objects []map[string]any, source string) {
	for _, object := range objects {
		kind := scalarString(object["kind"])
		label := source + ": " + kind + "/" + objectName(object)
		switch {
		case kind == "Namespace":
			if objectName(object) != labNamespace {
				g.fail("%s must name %s", label, labNamespace)
			}
		case !namespacedKinds[kind]:
			g.fail("%s is not an approved namespaced object", label)
		default:
			if namespace := namespaceOf(object); namespace != labNamespace {
				g.fail("%s has namespace %s, want %s in the raw and rendered forms", label, inspectValue(namespace), labNamespace)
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

// auditImages requires every image in every rendered pod template, init
// containers included, to be pinned to an exact sha256 digest, so no lab
// object can ever run floating tag text.
func auditImages(g *guard, objects []map[string]any) {
	for _, object := range objects {
		spec := podSpec(object)
		if spec == nil {
			continue
		}
		for _, group := range [...]string{"initContainers", "containers"} {
			containers, _ := spec[group].([]any)
			for _, entry := range containers {
				container, ok := entry.(map[string]any)
				if !ok {
					continue
				}
				image := scalarString(container["image"])
				if !digestPinRE.MatchString(image) {
					g.fail("%s/%s %s/%s image is not digest-pinned: %s",
						scalarString(object["kind"]), objectName(object), group, scalarString(container["name"]), strconv.Quote(image))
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

// inspectValue quotes a scalar the way the guard's messages always have:
// null as nil, strings in quotes.
func inspectValue(value any) string {
	switch typed := value.(type) {
	case nil:
		return "nil"
	case string:
		return strconv.Quote(typed)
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
