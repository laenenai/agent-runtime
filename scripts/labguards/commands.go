package main

import (
	"fmt"
	"os"
	"regexp"
	"strings"
)

// segmentSplitRE separates a logical command into the steps that each need
// their own deadline: the shell's ||, |, && and ; operators.
var segmentSplitRE = regexp.MustCompile(`\|\||\||&&|;`)

// externalStepRE matches the steps that reach outside the script: an
// unexpanded kube or buildx argument vector, or a bare kubectl or docker word.
var externalStepRE = regexp.MustCompile(`\$\{(?:kube|buildx)\[@\]\}|\b(?:kubectl|docker)\b`)

// labRunRE matches the lab's own process deadline wrapper: lab_run with a
// limit argument. The character classes are the exact space set the guard has
// always trimmed and matched.
var labRunRE = regexp.MustCompile(`\blab_run[ \t\n\v\f\r]+[^ \t\n\v\f\r]+`)

// builtinBoundRE matches the flags through which kubectl and its kin bound
// their own calls.
var builtinBoundRE = regexp.MustCompile(`--(?:request-timeout|timeout)=`)

// checkCommandBounds audits each lab script in paths. Every kubectl, docker
// or buildx step must carry its own deadline: a lab_run wrapper, or the
// command's built-in timeout flag. The steps of a pipeline and the branches of
// a conditional are checked separately, so a bound on one segment of a line
// never excuses another. Violations are returned one per line.
func checkCommandBounds(paths []string) error {
	var g guard
	for _, file := range paths {
		// #nosec G304 G703 -- file is a committed lab script named by the scripts test.
		data, err := os.ReadFile(file)
		if err != nil {
			return fmt.Errorf("read %s: %w", file, err)
		}
		for _, logical := range logicalLines(string(data)) {
			for _, segment := range segmentSplitRE.Split(logical.command, -1) {
				step := trimShellBlank(segment)
				if step == "" {
					continue
				}
				// Array declarations name the tools but run nothing, and the
				// tool probe is a loop header over plain names.
				// Array declarations name the tools but run nothing, and the
				// tool probe is a loop header over plain names.
				if strings.HasPrefix(step, "kube=(") ||
					strings.HasPrefix(step, "buildx=(") ||
					strings.HasPrefix(step, "for tool in ") {
					continue
				}
				if !externalStepRE.MatchString(step) {
					continue
				}
				if !labRunRE.MatchString(step) && !builtinBoundRE.MatchString(step) {
					g.fail("%s:%d: unbounded or partially bounded command: %s", file, logical.number, step)
				}
			}
		}
	}
	return g.err()
}

// logicalLine is one shell command with the number of the physical line it
// ends on.
type logicalLine struct {
	number  int
	command string
}

// shellBlank is the exact set of bytes the guard trims from either end of a
// line or step.
const shellBlank = " \t\n\v\f\r\x00"

// trimShellBlank trims shellBlank from both ends of s.
func trimShellBlank(s string) string {
	return strings.Trim(s, shellBlank)
}

// logicalLines reads a shell script and joins backslash continuations into
// single commands, each reported at the number of the physical line it ends
// on. A comment line standing alone is skipped; a comment reached in the
// middle of a continuation ends the command there, exactly as re-reading the
// joined text would. A file that ends mid-continuation reports what it
// collected, at its last line number.
func logicalLines(content string) []logicalLine {
	physical := strings.Split(content, "\n")
	// A stream that ends in a newline has no further line to read.
	if last := len(physical) - 1; physical[last] == "" && last > 0 {
		physical = physical[:last]
	}
	var lines []logicalLine
	var buffer strings.Builder
	lastNumber := 0
	for index, line := range physical {
		number := index + 1
		lastNumber = number
		if buffer.Len() == 0 && strings.HasPrefix(strings.TrimLeft(line, shellBlank), "#") {
			continue
		}
		stripped := trimShellBlank(line)
		if strings.HasSuffix(stripped, "\\") {
			buffer.WriteString(strings.TrimSuffix(stripped, "\\"))
			buffer.WriteString(" ")
			continue
		}
		lines = append(lines, logicalLine{number: number, command: buffer.String() + stripped})
		buffer.Reset()
	}
	if buffer.Len() > 0 {
		lines = append(lines, logicalLine{number: lastNumber, command: buffer.String()})
	}
	return lines
}
