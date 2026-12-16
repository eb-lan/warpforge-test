//go:build !linux && !windows

package warp

import (
	"errors"
	"syscall"
)

// CanSetMark checks whether socket policy mark (SO_MARK) is supported on this OS.
func CanSetMark() bool {
	return false
}

// SocketControl returns an optional socket control hook (no-op on this OS).
func SocketControl(_ uint32, _ int) func(network, address string, c syscall.RawConn) error {
	return nil
}

func isTransientUDPReadErr(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) ||
		errors.Is(err, syscall.ECONNREFUSED) ||
		errors.Is(err, syscall.EMSGSIZE) ||
		errors.Is(err, syscall.ENOBUFS)
}
