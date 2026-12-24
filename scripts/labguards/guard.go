package main

import (
	"errors"
	"fmt"
	"strings"
)

// guard collects invariant violations: one line each, all reported together
// when the audit finishes.
type guard struct {
	violations []string
}

// fail records one violation line.
func (g *guard) fail(format string, args ...any) {
	g.violations = append(g.violations, fmt.Sprintf(format, args...))
}

// err returns every collected violation in one error, or nil when the audit
// found none. The caller prints the error as-is: each violation is a line.
func (g *guard) err() error {
	if len(g.violations) == 0 {
		return nil
	}
	return errors.New(strings.Join(g.violations, "\n"))
}
