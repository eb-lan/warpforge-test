//go:build windows

package warp

import (
	"errors"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// CanSetMark reports false on Windows because Linux SO_MARK does not apply.
func CanSetMark() bool {
	return false
}

// SocketControl returns a socket hook disabling SIO_UDP_CONNRESET on Windows UDP sockets
// so ICMP Port Unreachable responses do not break subsequent reads on unconnected sockets.
func SocketControl(_ uint32, _ int) func(network, address string, c syscall.RawConn) error {
	return func(network, _ string, c syscall.RawConn) error {
		if network != "udp" && network != "udp4" && network != "udp6" {
			return nil
		}
		return c.Control(func(fd uintptr) {
			var zero uint32
			var bytesReturned uint32
			_ = windows.WSAIoctl(
				windows.Handle(fd),
				windows.SIO_UDP_CONNRESET,
				(*byte)(unsafe.Pointer(&zero)),
				uint32(unsafe.Sizeof(zero)),
				nil,
				0,
				&bytesReturned,
				nil,
				0,
			)
		})
	}
}

func isTransientUDPReadErr(err error) bool {
	return errors.Is(err, windows.WSAECONNRESET) ||
		errors.Is(err, windows.WSAENETRESET) ||
		errors.Is(err, windows.WSAECONNABORTED) ||
		errors.Is(err, windows.WSAEMSGSIZE)
}
