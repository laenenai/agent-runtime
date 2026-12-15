//go:build !linux

package node

import "errors"

// NewFirecrackerManager is the non-Linux stub. Firecracker boots microVMs
// through KVM and its jailer, both Linux-only, so selecting this backend
// elsewhere is a startup error rather than a silent fallback to something less
// isolated.
func NewFirecrackerManager(FirecrackerConfig) (VMManager, error) {
	return nil, errors.New("firecracker backend requires linux")
}
