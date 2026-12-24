// Command labguards holds the two structural guards the lab scripts test runs
// over the pn55 lab procedure: the lab manifests may contain only the approved
// namespaced objects, every image must be pinned to an exact sha256 digest and
// artifact-copy init containers must stay unprivileged, and every kubectl,
// docker or buildx step in the lab scripts must carry its own deadline. They
// live here, inside the module, so the merge gate needs no interpreter the
// toolchain does not already provide.
//
// Usage from the repository root (the lab scripts test calls both):
//
//	mise exec -- go run ./scripts/labguards manifest RENDERED MANIFEST_DIR
//	mise exec -- go run ./scripts/labguards commands SCRIPT...
package main

import (
	"errors"
	"fmt"
	"os"
)

// errUsage is the whole command surface: both guards take the same arguments
// their predecessor scripts did.
var errUsage = errors.New("usage: labguards manifest RENDERED MANIFEST_DIR | labguards commands SCRIPT")

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run dispatches one guard over args. It returns the guard's violations, or a
// usage or hard-input error; the caller prints whatever it returns on stderr
// and exits nonzero.
func run(args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "manifest":
		if len(args) != 3 {
			return errUsage
		}
		return checkManifest(args[1], args[2])
	case "commands":
		if len(args) < 2 {
			return errUsage
		}
		return checkCommandBounds(args[1:])
	default:
		return errUsage
	}
}
