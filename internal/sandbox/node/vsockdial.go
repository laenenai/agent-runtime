package node

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

// DialFirecrackerVsock returns a dial function for the envd client that opens
// one host-initiated vsock connection to port on the VM whose Firecracker unix
// socket is udsPath.
//
// Firecracker multiplexes host connections over that unix socket: the host
// writes "CONNECT <port>\n" and Firecracker answers with one line starting
// "OK " before the connection carries the guest stream. Any of the guest bytes
// that arrived in the same read as the reply are kept, not dropped, so the
// caller sees the whole HTTP response.
func DialFirecrackerVsock(udsPath string, port uint32) func(ctx context.Context) (net.Conn, error) {
	connect := "CONNECT " + strconv.FormatUint(uint64(port), 10) + "\n"
	return func(ctx context.Context) (net.Conn, error) {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "unix", udsPath)
		if err != nil {
			return nil, fmt.Errorf("vsock: dial: %w", err)
		}
		if deadline, ok := ctx.Deadline(); ok {
			_ = conn.SetDeadline(deadline)
		}
		if _, err := io.WriteString(conn, connect); err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("vsock: send connect request: %w", err)
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil {
			_ = conn.Close()
			return nil, fmt.Errorf("vsock: read handshake: %w", err)
		}
		if !strings.HasPrefix(line, "OK ") {
			// The reply is chosen by the guest side; do not echo it.
			_ = conn.Close()
			return nil, fmt.Errorf("vsock: connection refused by Firecracker")
		}
		// The handshake deadline was only for the handshake; the HTTP request
		// that follows has its own context.
		_ = conn.SetDeadline(time.Time{})
		return &bufferedConn{Conn: conn, r: br}, nil
	}
}

// bufferedConn is a net.Conn whose reads go through the bufio.Reader that
// consumed the handshake line, so bytes read past that line are not lost.
type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func (c *bufferedConn) Read(p []byte) (int, error) { return c.r.Read(p) }
