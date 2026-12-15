package tools

import "testing"

// TestMCPTargetAndScope pins the mapping from a gateway's exposed tool name to
// the token audience and the server-side scope agentgateway authorizes on.
func TestMCPTargetAndScope(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name     string
		exposed  string
		single   string
		targets  []string
		wantAud  string
		wantName string
	}{
		{name: "single target", exposed: "fx_convert", single: "tools", wantAud: "tools", wantName: "fx_convert"},
		{name: "multiplex tools", exposed: "tools_fx_convert", targets: []string{"notes", "tools"}, wantAud: "tools", wantName: "fx_convert"},
		{name: "multiplex notes with dot", exposed: "notes_notes.create", targets: []string{"notes", "tools"}, wantAud: "notes", wantName: "notes.create"},
		{name: "longest target wins", exposed: "tools_x_fx", targets: []string{"tools", "tools_x"}, wantAud: "tools_x", wantName: "fx"},
		{name: "unlisted prefix fails closed", exposed: "other_fx", targets: []string{"notes", "tools"}, wantAud: "", wantName: "other_fx"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()
			gotAud, gotName := mcpTargetAndScope(tt.exposed, tt.single, tt.targets)
			if gotAud != tt.wantAud || gotName != tt.wantName {
				t.Errorf("mcpTargetAndScope(%q) = %q/%q, want %q/%q",
					tt.exposed, gotAud, gotName, tt.wantAud, tt.wantName)
			}
		})
	}
}
