package node

// FirecrackerConfig configures the Firecracker backend.
//
// Every VM runs under the jailer: FirecrackerBin is copied into a chroot below
// ChrootBase, the VM's drives live inside that chroot, and the process runs as
// UID/GID. The root filesystem for Image is <ImagesDir>/<Image>.ext4. UID and
// GID must be a non-root user: a node that lets Firecracker run as root inside
// its jail has no privilege boundary at all.
type FirecrackerConfig struct {
	FirecrackerBin string
	JailerBin      string
	KernelPath     string
	ImagesDir      string
	ChrootBase     string
	UID            int
	GID            int
}
