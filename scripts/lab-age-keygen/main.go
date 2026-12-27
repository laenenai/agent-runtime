// Command lab-age-keygen generates the runtime lab's input age identity: one
// age X25519 identity, written to the file named by the command's single
// argument and nowhere else. scripts/lab-runtime-deploy.sh stages that file
// into the input-age-identity Secret; the runtime publishes the identity's
// recipient at /.well-known/age-recipient and the gateway opens the inputs
// the app encrypted to that recipient with the same identity. The identity
// is the file's content only — it never reaches stdout, stderr, argv or a
// log, and the command prints nothing on success.
//
// age-keygen is not a declared mise tool and the module already depends on
// filippo.io/age through internal/agex, so the lab generates the identity
// with the module's own code instead of adding a binary dependency.
//
// Usage from the repository root (scripts/lab-runtime-deploy.sh calls it):
//
//	mise exec -- go run ./scripts/lab-age-keygen OUTPUT
package main

import (
	"errors"
	"fmt"
	"os"

	"github.com/laenenai/agent-runtime/internal/agex"
)

// errUsage is the command's whole argument surface: exactly one output path.
var errUsage = errors.New("usage: lab-age-keygen OUTPUT")

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

// run writes one fresh age identity to the file at args[0], mode 0600,
// refusing to overwrite an existing file. It returns errors for main to
// print; the identity itself is only ever the file's content.
func run(args []string) error {
	if len(args) != 1 || args[0] == "" {
		return errUsage
	}
	identity, err := agex.Generate()
	if err != nil {
		return fmt.Errorf("lab-age-keygen: %w", err)
	}
	// #nosec G304 G703 -- the deploy script names this file inside its own
	// trap-cleaned, umask-077 work dir; the path is an output the caller
	// controls, never a secret.
	file, err := os.OpenFile(args[0], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return fmt.Errorf("lab-age-keygen: create the identity file: %w", err)
	}
	if _, err := fmt.Fprintln(file, identity.String()); err != nil {
		_ = file.Close()
		return fmt.Errorf("lab-age-keygen: write the identity: %w", err)
	}
	if err := file.Close(); err != nil {
		return fmt.Errorf("lab-age-keygen: close the identity file: %w", err)
	}
	return nil
}
