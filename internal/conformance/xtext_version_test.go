package conformance_test

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func xTextVersion(t *testing.T, path string) string {
	t.Helper()
	raw, err := os.ReadFile(path) // #nosec G304 -- a fixed repository go.mod path, not request input.
	if err != nil {
		t.Fatalf("read go.mod: %v", err)
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) >= 2 && fields[0] == "golang.org/x/text" {
			return fields[1]
		}
	}
	t.Fatalf("%s does not require golang.org/x/text", path)
	return ""
}

func TestXTextVersionInSync(t *testing.T) {
	t.Parallel()
	rootModule := xTextVersion(t, filepath.Join("..", "..", "go.mod"))
	sdkModule := xTextVersion(t, filepath.Join("..", "..", "sdk", "go", "go.mod"))
	if rootModule != sdkModule {
		t.Errorf("golang.org/x/text version mismatch: root go.mod has %s, sdk/go/go.mod has %s", rootModule, sdkModule)
	}
}
