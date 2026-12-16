//go:build linux

package warp

import (
	"errors"
	"syscall"

	"golang.org/x/sys/unix"
)

// CanSetMark checks whether the current process has privileges (CAP_NET_ADMIN / root)
// to apply SO_MARK on sockets.
func CanSetMark() bool {
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
	if err != nil {
		return false
	}
	defer unix.Close(fd)
	return unix.SetsockoptInt(fd, unix.SOL_SOCKET, unix.SO_MARK, 1) == nil
}

// SocketControl returns a Control hook that sets SO_MARK (when mark != 0)
// and optionally clamps TCP_MAXSEG (when maxseg > 0).
func SocketControl(mark uint32, maxseg int) func(network, address string, c syscall.RawConn) error {
	if mark == 0 && maxseg <= 0 {
		return nil
	}
	return func(_, _ string, c syscall.RawConn) error {
		var opErr error
		if err := c.Control(func(fd uintptr) {
			if mark != 0 {
				if opErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_MARK, int(mark)); opErr != nil {
					return
				}
			}
			if maxseg > 0 {
				opErr = unix.SetsockoptInt(int(fd), unix.IPPROTO_TCP, unix.TCP_MAXSEG, maxseg)
			}
		}); err != nil {
			return err
		}
		return opErr
	}
}

func isTransientUDPReadErr(err error) bool {
	return errors.Is(err, unix.ECONNRESET) ||
		errors.Is(err, unix.ECONNREFUSED) ||
		errors.Is(err, unix.EMSGSIZE) ||
		errors.Is(err, unix.ENOBUFS)
}
