//go:build linux

package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"sync"

	"golang.org/x/sys/unix"
)

// listenVSock listens on port on every vsock address. The guest's only transport
// is vsock, so this is the production path; the unix listener exists for local
// development.
func listenVSock(port uint32) (net.Listener, error) {
	fd, err := unix.Socket(unix.AF_VSOCK, unix.SOCK_STREAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("envd: vsock socket: %w", err)
	}
	if err := unix.Bind(fd, &unix.SockaddrVM{CID: unix.VMADDR_CID_ANY, Port: port}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("envd: vsock bind port %d: %w", port, err)
	}
	if err := unix.Listen(fd, 128); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("envd: vsock listen port %d: %w", port, err)
	}
	return &vsockListener{fd: fd, port: port}, nil
}

// vsockListener accepts AF_VSOCK connections and exposes them as net.Conns.
// net cannot wrap a vsock socket itself, so the accepted descriptor is handed to
// os.File, which gives the connection working deadlines through the runtime
// poller — http.Server sets ReadHeaderTimeout.
type vsockListener struct {
	fd   int
	port uint32
	once sync.Once
}

func (l *vsockListener) Accept() (net.Conn, error) {
	for {
		nfd, sa, err := unix.Accept4(l.fd, unix.SOCK_CLOEXEC)
		if err != nil {
			if errors.Is(err, unix.EINTR) {
				continue
			}
			if errors.Is(err, unix.EBADF) || errors.Is(err, unix.EINVAL) {
				return nil, net.ErrClosed
			}
			return nil, fmt.Errorf("envd: vsock accept: %w", err)
		}
		// os.NewFile only registers the descriptor with the poller when it is
		// non-blocking, which is what makes SetDeadline work.
		if err := unix.SetNonblock(nfd, true); err != nil {
			_ = unix.Close(nfd)
			return nil, fmt.Errorf("envd: vsock nonblock: %w", err)
		}
		f := os.NewFile(uintptr(nfd), "vsock-conn")
		if f == nil {
			_ = unix.Close(nfd)
			return nil, errors.New("envd: vsock: wrap connection")
		}
		remote := net.Addr(vsockAddr{cid: unix.VMADDR_CID_ANY})
		if vm, ok := sa.(*unix.SockaddrVM); ok {
			remote = vsockAddr{cid: vm.CID, port: vm.Port}
		}
		return &vsockConn{File: f, remote: remote}, nil
	}
}

func (l *vsockListener) Close() error {
	var err error
	l.once.Do(func() {
		// Shutdown wakes a blocked Accept; Close alone does not on Linux.
		_ = unix.Shutdown(l.fd, unix.SHUT_RDWR)
		err = unix.Close(l.fd)
	})
	return err
}

func (l *vsockListener) Addr() net.Addr {
	return vsockAddr{cid: unix.VMADDR_CID_ANY, port: l.port}
}

// vsockConn is one accepted connection. os.File supplies Read, Write, Close and
// the deadline methods.
type vsockConn struct {
	*os.File
	remote net.Addr
}

func (c *vsockConn) LocalAddr() net.Addr  { return vsockAddr{cid: unix.VMADDR_CID_ANY, port: 0} }
func (c *vsockConn) RemoteAddr() net.Addr { return c.remote }

// vsockAddr is a vsock endpoint. Only the port on the listener side matters to
// envd; the rest is there because net.Conn requires an address.
type vsockAddr struct {
	cid  uint32
	port uint32
}

func (a vsockAddr) Network() string { return "vsock" }

func (a vsockAddr) String() string {
	return "vsock:" + strconv.FormatUint(uint64(a.cid), 10) + ":" + strconv.FormatUint(uint64(a.port), 10)
}
