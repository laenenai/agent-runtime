package testenv

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// AccountTransfers lists import/export declarations in the real dev NATS
// configuration. It lets permission tests fail closed when a new account edge
// appears instead of trusting an example or a hand-maintained inventory.
func AccountTransfers() ([]string, error) {
	_, source, _, ok := runtime.Caller(0)
	if !ok {
		return nil, fmt.Errorf("testenv: locate source tree")
	}
	path := filepath.Join(filepath.Dir(source), "..", "..", "deploy", "dev", "nats", "nats.conf")
	raw, err := os.ReadFile(path) //nolint:gosec // fixed repository path
	if err != nil {
		return nil, fmt.Errorf("testenv: read NATS config: %w", err)
	}
	var transfers []string
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	line := 0
	for scanner.Scan() {
		line++
		text := scanner.Text()
		if comment := strings.Index(text, "#"); comment >= 0 {
			text = text[:comment]
		}
		text = strings.TrimSpace(text)
		word, _, _ := strings.Cut(text, " ")
		word = strings.Trim(word, "{:")
		switch word {
		case "import", "imports", "export", "exports":
			transfers = append(transfers, fmt.Sprintf("line %d", line))
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("testenv: scan NATS config: %w", err)
	}
	return transfers, nil
}
