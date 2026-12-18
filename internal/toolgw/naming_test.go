package toolgw_test

import (
	"testing"

	"github.com/laenenai/agent-runtime/internal/toolgw"
)

func TestWireNameRoundTrip(t *testing.T) {
	t.Parallel()
	cases := []struct {
		name      string
		qualified string
		wire      string
	}{
		{name: "app", qualified: "app/flowdoc_get", wire: "app_flowdoc_get"},
		{name: "provider", qualified: "toolsd/fx_convert", wire: "toolsd_fx_convert"},
		{name: "provider with hyphen", qualified: "search-web/search_issues", wire: "search-web_search_issues"},
		{name: "connected", qualified: "mcp/con_01J9Z8K3M4N5P6Q7R8S9T0V1W2/read_doc", wire: "mcp_01j9z8k3m4n5p6q7r8s9t0v1w2_read_doc"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			wire, ok := toolgw.WireName(tc.qualified)
			if !ok || wire != tc.wire {
				t.Fatalf("WireName(%q) = %q, %v; want %q, true", tc.qualified, wire, ok, tc.wire)
			}
			qualified, ok := toolgw.QualifiedName(tc.wire)
			if !ok || qualified != tc.qualified {
				t.Fatalf("QualifiedName(%q) = %q, %v; want %q, true", tc.wire, qualified, ok, tc.qualified)
			}
			prefix, tool, ok := toolgw.SplitWireName(tc.wire)
			if !ok {
				t.Fatalf("SplitWireName(%q) refused", tc.wire)
			}
			wantPrefix, wantTool, _ := splitQualifiedForTest(tc.qualified)
			if prefix != wantPrefix || tool != wantTool {
				t.Fatalf("SplitWireName(%q) = (%q, %q), want (%q, %q)", tc.wire, prefix, tool, wantPrefix, wantTool)
			}
		})
	}

	invalidQualified := []string{
		"",
		"app",
		"app/",
		"/tool",
		"app/Bad",
		"app/flowdoc get",
		"my_provider/tool",
		"local/tool",
		"builtin/tool",
		"mcp/tool",
		"toolsd/fx_convert/extra",
		"mcp/con_bad/read",
		"mcp/con_01J9Z8K3M4N5P6Q7R8S9T0V1W2/",
	}
	for _, qualified := range invalidQualified {
		if wire, ok := toolgw.WireName(qualified); ok {
			t.Errorf("WireName(%q) = %q, want refusal", qualified, wire)
		}
	}

	invalidWire := []string{
		"",
		"app_",
		"_tool",
		"app",
		"app_bad tool",
		"local_tool",
		"builtin_tool",
		"mcp_bad_read",
		"mcp_01J9Z8K3M4N5P6Q7R8S9T0V1W2_",
		"mcp_01j9z8k3m4n5p6q7r8s9t0v1w2_Bad",
	}
	for _, wire := range invalidWire {
		if qualified, ok := toolgw.QualifiedName(wire); ok {
			t.Errorf("QualifiedName(%q) = %q, want refusal", wire, qualified)
		}
	}
}

func splitQualifiedForTest(qualified string) (prefix, tool string, ok bool) {
	for i := len(qualified) - 1; i >= 0; i-- {
		if qualified[i] == '/' {
			if qualified[:i] == "mcp" && i+2 < len(qualified) {
				// keep the connection id in the prefix
				for j := i + 1; j < len(qualified); j++ {
					if qualified[j] == '/' {
						return qualified[:j], qualified[j+1:], true
					}
				}
			}
			return qualified[:i], qualified[i+1:], true
		}
	}
	return "", "", false
}
