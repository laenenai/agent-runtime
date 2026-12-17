package appauth

import (
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"testing"
)

// protoFieldRE captures the name of one proto field declaration. It accepts
// the optional "repeated"/"optional" modifier and the type before the name, so
// `repeated ContextEntry ctx = 14 [` yields ctx as well as `string iss = 1 [`.
var protoFieldRE = regexp.MustCompile(`(?m)^\s+(?:repeated\s+|optional\s+)?[A-Za-z0-9_.]+\s+(\w+)\s*=\s*\d+`)

// protoMessageFields returns the field names of one top-level message, in file
// order.
func protoMessageFields(t *testing.T, file, message string) []string {
	t.Helper()
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		t.Fatal("cannot locate the source tree")
	}
	path := filepath.Join(filepath.Dir(source), "..", "..",
		"docs", "contracts", "app-runtime-v1", "app", "threads", "v1", file)
	data, err := os.ReadFile(path) // #nosec G304 -- the path is this repository's fixed contract tree.
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	bodyRE := regexp.MustCompile(`(?ms)^message ` + message + ` \{\n(.*?)^\}`)
	match := bodyRE.FindSubmatch(data)
	if match == nil {
		t.Fatalf("%s: message %s not found", file, message)
	}
	var names []string
	for _, m := range protoFieldRE.FindAllStringSubmatch(string(match[1]), -1) {
		names = append(names, m[1])
	}
	if len(names) == 0 {
		t.Fatalf("%s: message %s has no fields", file, message)
	}
	return names
}

// jsonTags returns the JSON member names a wire struct declares.
func jsonTags(v any) []string {
	typ := reflect.TypeOf(v)
	var tags []string
	for i := range typ.NumField() {
		tag := typ.Field(i).Tag.Get("json")
		if comma := strings.IndexByte(tag, ','); comma >= 0 {
			tag = tag[:comma]
		}
		if tag == "" || tag == "-" {
			continue
		}
		tags = append(tags, tag)
	}
	return tags
}

// TestDriftAgainstProto fails the build when the contract's proto field names
// and the Go wire structs' JSON tags disagree.
func TestDriftAgainstProto(t *testing.T) {
	t.Parallel()
	table := []struct {
		file    string
		message string
		wire    any
	}{
		{"thread_settings.proto", "ThreadSettings", settingsWire{}},
		{"thread_settings.proto", "RunLimits", limitsWire{}},
		{"thread_settings.proto", "ModelPolicy", modelPolicyWire{}},
		{"signed_documents.proto", "MessageTokenClaims", messageWire{}},
	}

	for _, tc := range table {
		t.Run(tc.message, func(t *testing.T) {
			t.Parallel()
			got := jsonTags(tc.wire)
			want := protoMessageFields(t, tc.file, tc.message)
			sort.Strings(got)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("%s Go tags = %v, proto fields = %v", tc.message, got, want)
			}
		})
	}
}
