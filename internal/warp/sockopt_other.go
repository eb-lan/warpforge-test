//go:build !linux

package warp

import "syscall"

func CanSetMark() bool {
	return false
}

func SocketControl(_ uint32, _ int) func(network, address string, c syscall.RawConn) error {
	return nil
}
