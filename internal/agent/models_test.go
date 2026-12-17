package agent

import (
	"reflect"
	"testing"
)

// TestParseModelClasses checks MODEL_CLASSES: a comma-separated model=class
// list beside MODELS. A malformed entry is a startup error rather than a model
// that silently has no class.
func TestParseModelClasses(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name    string
		raw     string
		want    map[string]string
		wantErr bool
	}{
		{name: "empty", raw: "", want: map[string]string{}},
		{name: "one local", raw: "qwen-local=local", want: map[string]string{"qwen-local": "local"}},
		{
			name: "local and public",
			raw:  "qwen-local=local,deepseek-flash=public",
			want: map[string]string{"qwen-local": "local", "deepseek-flash": "public"},
		},
		{
			name: "spaces and blanks",
			raw:  " qwen-local = local , , deepseek-flash = public ,",
			want: map[string]string{"qwen-local": "local", "deepseek-flash": "public"},
		},
		{name: "missing equals", raw: "qwen-local", wantErr: true},
		{name: "empty model", raw: "=local", wantErr: true},
		{name: "empty class", raw: "qwen-local=", wantErr: true},
		{name: "unknown class", raw: "qwen-local=secret", wantErr: true},
		{name: "duplicate conflicting", raw: "m=local,m=public", wantErr: true},
		{
			name: "duplicate same",
			raw:  "m=local,m=local",
			want: map[string]string{"m": "local"},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			got, err := ParseModelClasses(tc.raw)
			if tc.wantErr {
				if err == nil {
					t.Fatalf("ParseModelClasses(%q) = %v, want an error", tc.raw, got)
				}
				return
			}
			if err != nil {
				t.Fatalf("ParseModelClasses(%q): %v", tc.raw, err)
			}
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("ParseModelClasses(%q) = %v, want %v", tc.raw, got, tc.want)
			}
		})
	}
}
