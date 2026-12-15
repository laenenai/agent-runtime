//go:build !linux

package main

import (
	"errors"
	"net"
)

// listenVSock only exists where vsock does. The development path (-unix) is the
// only one available on other systems.
func listenVSock(uint32) (net.Listener, error) {
	return nil, errors.New("envd: vsock is only available on linux")
}
