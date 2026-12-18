// Package toolgw is the runtime's MCP tool gateway: it verifies the runtime's
// per-call tool token, selects the caller's view, and forwards one MCP request
// to one upstream.
//
// Invariant: no refusal names why it failed, and nothing here logs or returns a
// token, a URL carrying credentials, tool arguments or tool results.
package toolgw

import (
	"regexp"
	"strings"
)

var (
	providerNamePattern = regexp.MustCompile(`^[a-z][a-z0-9-]{1,30}$`)
	toolNamePattern     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	conULIDPattern      = regexp.MustCompile(`^[0-9a-hjkmnp-tv-z]{26}$`)
	conQualifiedPattern = regexp.MustCompile(`^con_[0-9A-HJKMNP-TV-Z]{26}$`)
	reservedProviders   = map[string]bool{"app": true, "builtin": true, "mcp": true, "local": true}
)

const maxQualifiedToolName = 128

// validProviderName reports whether name is a configured provider name: it
// cannot contain an underscore, so the first underscore in a wire name is always
// the prefix separator.
func validProviderName(name string) bool {
	return providerNamePattern.MatchString(name) && !reservedProviders[name]
}

// SplitWireName splits an MCP wire name ("app_tool", "provider_tool" or
// "mcp_<con>_<tool>") into its qualified prefix and its bare upstream tool
// name. The prefix is "app", a provider name, or "mcp/con_<id>".
func SplitWireName(wire string) (prefix, tool string, ok bool) {
	if wire == "" {
		return "", "", false
	}
	if rest, found := strings.CutPrefix(wire, "mcp_"); found {
		con, tool, ok := splitConWire(rest)
		if !ok {
			return "", "", false
		}
		return "mcp/" + con, tool, true
	}
	prefix, tool, ok = strings.Cut(wire, "_")
	if !ok || tool == "" || !toolNamePattern.MatchString(tool) {
		return "", "", false
	}
	if prefix == "app" {
		return prefix, tool, true
	}
	if !validProviderName(prefix) {
		return "", "", false
	}
	return prefix, tool, true
}

// splitConWire splits the part after "mcp_" into a lowercase ULID and tool.
func splitConWire(rest string) (con, tool string, ok bool) {
	if len(rest) < 26+1+1 || rest[26] != '_' {
		return "", "", false
	}
	raw := rest[:26]
	if !conULIDPattern.MatchString(raw) {
		return "", "", false
	}
	tool = rest[27:]
	if !toolNamePattern.MatchString(tool) {
		return "", "", false
	}
	con = "con_" + strings.ToUpper(raw)
	if !conQualifiedPattern.MatchString(con) {
		return "", "", false
	}
	return con, tool, true
}

// QualifiedName converts an MCP wire name to its qualified name (design §3,
// contract §12c): app_<tool> becomes app/<tool>, <provider>_<tool> becomes
// <provider>/<tool>, and mcp_<con>_<tool> becomes mcp/con_<id>/<tool>.
func QualifiedName(wire string) (string, bool) {
	prefix, tool, ok := SplitWireName(wire)
	if !ok {
		return "", false
	}
	qualified := prefix + "/" + tool
	if len(qualified) > maxQualifiedToolName {
		return "", false
	}
	return qualified, true
}

// WireName converts a qualified tool name to the MCP wire form. It refuses
// anything outside the design §3 and contract §12c shapes.
func WireName(qualified string) (string, bool) {
	if qualified == "" || len(qualified) > maxQualifiedToolName {
		return "", false
	}
	if rest, found := strings.CutPrefix(qualified, "mcp/"); found {
		con, tool, ok := strings.Cut(rest, "/")
		if !ok || strings.Contains(tool, "/") {
			return "", false
		}
		if !conQualifiedPattern.MatchString(con) || !toolNamePattern.MatchString(tool) {
			return "", false
		}
		return "mcp_" + strings.ToLower(con[len("con_"):]) + "_" + tool, true
	}
	prefix, tool, ok := strings.Cut(qualified, "/")
	if !ok || tool == "" || strings.Contains(tool, "/") || !toolNamePattern.MatchString(tool) {
		return "", false
	}
	if prefix == "app" {
		return "app_" + tool, true
	}
	if !validProviderName(prefix) {
		return "", false
	}
	return prefix + "_" + tool, true
}
