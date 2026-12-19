// Command specmerge builds the OpenAPI document apigw serves: the spec
// protoc-gen-connect-openapi generated from the protos, with the integration
// guide as its info.description, written as YAML and as JSON.
//
// `mise run generate` runs it after buf, so the embedded files are reproducible
// from the protos and docs/api/guide.md, and generate-check catches drift.
//
// Usage: specmerge <generated spec.yaml> <guide.md> <out dir>
package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"gopkg.in/yaml.v3"
)

// Audience tags, in the order they appear in the document. Every operation
// belongs to exactly one, and every path in the generated spec must be named in
// operationGroups: a new RPC without a tag fails generation rather than
// shipping ungrouped.
const (
	tagAppProtocol = "App protocol"
	tagDeployment  = "Deployment"
	tagLegacy      = "Legacy (removed in R3)"
)

// operationGroup is one operation's audience and, when it has one, the line
// appended to its description.
type operationGroup struct {
	path   string
	tag    string
	suffix string
}

// operationGroups is the explicit operation path -> tag table. Legacy entries
// also carry the one-line replacement suffix required on every deprecated
// operation.
var operationGroups = []operationGroup{
	// App protocol: signed calls an integrating app makes.
	{path: "/laenenai.agentruntime.threads.v1.ThreadService/CreateThread", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.threads.v1.ThreadService/UpdateThreadSettings", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.threads.v1.ThreadService/SendMessage", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.threads.v1.ThreadService/ShredThread", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.threads.v1.ThreadService/ShredRun", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.v1.RunService/WatchRun", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.v1.RunService/GetRunStatus", tag: tagAppProtocol},
	{path: "/laenenai.agentruntime.v1.ControlService/ApplyAppControl", tag: tagAppProtocol},

	// Deployment: deployment information only, no tenant data.
	{path: "/laenenai.agentruntime.threads.v1.ThreadService/ListModels", tag: tagDeployment},

	// Legacy: run-token or operator-only paths removed in R3.
	{
		path:   "/laenenai.agentruntime.v1.ThreadService/SendMessage",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use laenenai.agentruntime.threads.v1.ThreadService/SendMessage (apps).",
	},
	{
		path:   "/laenenai.agentruntime.v1.ThreadService/ListModels",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use laenenai.agentruntime.threads.v1.ThreadService/ListModels with the app's client certificate.",
	},
	{
		path:   "/laenenai.agentruntime.v1.ThreadService/EndThread",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use ApplyAppControl with an app-signed end_thread control command.",
	},
	{
		path:   "/laenenai.agentruntime.v1.ThreadService/GetArtifact",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use output grants on SendMessage.",
	},
	{
		path:   "/laenenai.agentruntime.v1.RunService/CancelRun",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use ApplyAppControl with an app-signed cancel_run control command.",
	},
	{
		path:   "/laenenai.agentruntime.v1.RunService/Approve",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use the app-signed app-approval+jwt approval command.",
	},
	{
		path:   "/laenenai.agentruntime.v1.ControlService/Stop",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use artctl with operator credentials.",
	},
	{
		path:   "/laenenai.agentruntime.v1.ControlService/Resume",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use artctl with operator credentials.",
	},
	{
		path:   "/laenenai.agentruntime.v1.ControlService/List",
		tag:    tagLegacy,
		suffix: "Removed in R3 (one protocol); use artctl with operator credentials.",
	},
}

// audienceTags is the top-level tag list, in display order.
var audienceTags = []struct{ name, description string }{
	{name: tagAppProtocol, description: "Signed calls an integrating app makes."},
	{name: tagDeployment, description: "Deployment information that carries no tenant data."},
	{name: tagLegacy, description: "Run-token paths removed in R3 (one protocol)."},
}

func main() {
	if len(os.Args) != 4 {
		slog.Error("specmerge: usage: specmerge <generated spec.yaml> <guide.md> <out dir>")
		os.Exit(2)
	}
	if err := run(os.Args[1], os.Args[2], os.Args[3]); err != nil {
		slog.Error("specmerge: exit", "error", err)
		os.Exit(1)
	}
}

func run(specPath, guidePath, outDir string) error {
	raw, err := os.ReadFile(specPath) //nolint:gosec // a path from the generate task, not request data
	if err != nil {
		return fmt.Errorf("read the spec: %w", err)
	}
	guide, err := os.ReadFile(guidePath) //nolint:gosec // a path from the generate task, not request data
	if err != nil {
		return fmt.Errorf("read the guide: %w", err)
	}
	var doc yaml.Node
	if err := yaml.Unmarshal(raw, &doc); err != nil {
		return fmt.Errorf("decode the spec: %w", err)
	}
	if doc.Kind != yaml.DocumentNode || len(doc.Content) != 1 || doc.Content[0].Kind != yaml.MappingNode {
		return errors.New("the spec is not one YAML mapping")
	}
	info := mappingValue(doc.Content[0], "info")
	if info == nil || info.Kind != yaml.MappingNode {
		return errors.New("the spec has no info object")
	}
	setDescription(info, strings.TrimSpace(string(guide))+"\n")
	if err := applyOperationGroups(doc.Content[0]); err != nil {
		return err
	}

	var yamlOut bytes.Buffer
	yamlOut.WriteString("# Generated by `mise run generate` from gen/openapi/agentruntime.openapi.yaml\n")
	yamlOut.WriteString("# and docs/api/guide.md. DO NOT EDIT.\n")
	enc := yaml.NewEncoder(&yamlOut)
	enc.SetIndent(2)
	if err := enc.Encode(&doc); err != nil {
		return fmt.Errorf("encode YAML: %w", err)
	}
	if err := enc.Close(); err != nil {
		return fmt.Errorf("encode YAML: %w", err)
	}

	var compact bytes.Buffer
	if err := writeJSON(&compact, doc.Content[0]); err != nil {
		return fmt.Errorf("encode JSON: %w", err)
	}
	var jsonOut bytes.Buffer
	if err := json.Indent(&jsonOut, compact.Bytes(), "", "  "); err != nil {
		return fmt.Errorf("indent JSON: %w", err)
	}
	jsonOut.WriteByte('\n')

	if err := os.WriteFile(filepath.Join(outDir, "openapi.yaml"), yamlOut.Bytes(), 0o644); err != nil { //nolint:gosec // a committed source file, readable like the rest of the tree
		return fmt.Errorf("write openapi.yaml: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "openapi.json"), jsonOut.Bytes(), 0o644); err != nil { //nolint:gosec // a committed source file, readable like the rest of the tree
		return fmt.Errorf("write openapi.json: %w", err)
	}
	return nil
}

// applyOperationGroups replaces every operation's generated service tag with
// its audience tag, marks legacy operations deprecated and appends their
// replacement note, and sets the top-level tag list in audience order.
func applyOperationGroups(root *yaml.Node) error {
	paths := mappingValue(root, "paths")
	if paths == nil || paths.Kind != yaml.MappingNode {
		return errors.New("the spec has no paths object")
	}
	byPath := make(map[string]operationGroup, len(operationGroups))
	for _, g := range operationGroups {
		byPath[g.path] = g
	}
	seen := make(map[string]bool, len(operationGroups))
	for i := 0; i+1 < len(paths.Content); i += 2 {
		path := paths.Content[i].Value
		item := paths.Content[i+1]
		if item.Kind != yaml.MappingNode {
			return fmt.Errorf("path %s is not a mapping", path)
		}
		g, ok := byPath[path]
		if !ok {
			return fmt.Errorf("untagged operation %s: add it to operationGroups", path)
		}
		seen[path] = true
		op := mappingValue(item, "post")
		if op == nil || op.Kind != yaml.MappingNode {
			return fmt.Errorf("path %s has no post operation", path)
		}
		if err := tagOperation(op, g); err != nil {
			return fmt.Errorf("tag %s: %w", path, err)
		}
	}
	for _, g := range operationGroups {
		if !seen[g.path] {
			return fmt.Errorf("operationGroups names %s, which the generated spec does not contain", g.path)
		}
	}
	setAudienceTags(root)
	return nil
}

// tagOperation sets one operation's audience tag and legacy markers.
func tagOperation(op *yaml.Node, g operationGroup) error {
	setMappingValue(op, "tags", &yaml.Node{
		Kind:    yaml.SequenceNode,
		Tag:     "!!seq",
		Content: []*yaml.Node{{Kind: yaml.ScalarNode, Tag: "!!str", Value: g.tag}},
	})
	if g.tag == tagLegacy {
		setMappingValue(op, "deprecated", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: "true"})
	}
	if g.suffix == "" {
		return nil
	}
	desc := mappingValue(op, "description")
	text := ""
	if desc != nil {
		if desc.Kind != yaml.ScalarNode {
			return errors.New("description is not a scalar")
		}
		text = strings.TrimRight(desc.Value, "\n")
	}
	setMappingValue(op, "description", &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: text + "\n\n" + g.suffix,
		Style: yaml.LiteralStyle,
	})
	return nil
}

// setAudienceTags replaces the document's top-level tags with the audience
// tags in display order.
func setAudienceTags(root *yaml.Node) {
	seq := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, t := range audienceTags {
		seq.Content = append(seq.Content, &yaml.Node{
			Kind: yaml.MappingNode,
			Tag:  "!!map",
			Content: []*yaml.Node{
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "name"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: t.name},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: "description"},
				{Kind: yaml.ScalarNode, Tag: "!!str", Value: t.description},
			},
		})
	}
	setMappingValue(root, "tags", seq)
}

// setMappingValue replaces or adds key's value in a mapping.
func setMappingValue(m *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			m.Content[i+1] = value
			return
		}
	}
	m.Content = append(m.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

// mappingValue returns the value node for key in a mapping, or nil.
func mappingValue(m *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(m.Content); i += 2 {
		if m.Content[i].Value == key {
			return m.Content[i+1]
		}
	}
	return nil
}

// setDescription replaces or adds info.description as a literal block.
func setDescription(info *yaml.Node, text string) {
	value := &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: text, Style: yaml.LiteralStyle}
	for i := 0; i+1 < len(info.Content); i += 2 {
		if info.Content[i].Value == "description" {
			info.Content[i+1] = value
			return
		}
	}
	info.Content = append(info.Content,
		&yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: "description"}, value)
}

// writeJSON writes a YAML node as JSON, keeping the mapping order so the two
// files read the same.
func writeJSON(buf *bytes.Buffer, n *yaml.Node) error {
	switch n.Kind {
	case yaml.MappingNode:
		buf.WriteByte('{')
		for i := 0; i+1 < len(n.Content); i += 2 {
			if i > 0 {
				buf.WriteByte(',')
			}
			key, err := json.Marshal(n.Content[i].Value)
			if err != nil {
				return err
			}
			buf.Write(key)
			buf.WriteByte(':')
			if err := writeJSON(buf, n.Content[i+1]); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	case yaml.SequenceNode:
		buf.WriteByte('[')
		for i, c := range n.Content {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeJSON(buf, c); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case yaml.ScalarNode:
		var v any
		if err := n.Decode(&v); err != nil {
			return err
		}
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		buf.Write(b)
	case yaml.AliasNode:
		return writeJSON(buf, n.Alias)
	default:
		return fmt.Errorf("unexpected YAML node kind %d", n.Kind)
	}
	return nil
}
