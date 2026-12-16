package warp

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strconv"
	"sync/atomic"

	"github.com/amnezia-vpn/amneziawg-go/v3/conn"
)

type liteBind struct {
	bypassMark uint32
	udpConn    *net.UDPConn
	closed     atomic.Bool
}

type endpointAddr struct {
	dst netip.AddrPort
}

func newLiteBind(bypassMark uint32) *liteBind {
	return &liteBind{bypassMark: bypassMark}
}

func (b *liteBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.closed.Store(false)
	var lc net.ListenConfig
	if ctrl := SocketControl(b.bypassMark, 0); ctrl != nil {
		lc.Control = ctrl
	}
	pc, err := lc.ListenPacket(context.Background(), "udp4", net.JoinHostPort("", strconv.Itoa(int(port))))
	if err != nil {
		return nil, 0, err
	}
	c := pc.(*net.UDPConn)
	b.udpConn = c
	actual := uint16(c.LocalAddr().(*net.UDPAddr).Port)
	return []conn.ReceiveFunc{b.receive}, actual, nil
}

func (b *liteBind) receive(bufs [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
	for {
		if b.closed.Load() {
			return 0, net.ErrClosed
		}
		n, addr, err := b.udpConn.ReadFromUDPAddrPort(bufs[0])
		if err == nil {
			sizes[0] = n
			eps[0] = &endpointAddr{dst: addr}
			return 1, nil
		}
		if b.closed.Load() || errors.Is(err, net.ErrClosed) {
			return 0, net.ErrClosed
		}
		if ne, ok := err.(net.Error); ok && ne.Timeout() {
			continue
		}
		if isTransientUDPReadErr(err) {
			continue
		}
		return 0, err
	}
}

func (b *liteBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	dst := ep.(*endpointAddr).dst
	for _, buf := range bufs {
		if _, err := b.udpConn.WriteToUDPAddrPort(buf, dst); err != nil {
			return err
		}
	}
	return nil
}

func (b *liteBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	addr, err := netip.ParseAddrPort(s)
	if err != nil {
		return nil, err
	}
	return &endpointAddr{dst: addr}, nil
}

func (b *liteBind) Close() error {
	b.closed.Store(true)
	if b.udpConn == nil {
		return nil
	}
	return b.udpConn.Close()
}

func (b *liteBind) SetMark(uint32) error { return nil }
func (b *liteBind) BatchSize() int       { return 1 }

func (e *endpointAddr) ClearSrc()           {}
func (e *endpointAddr) SrcToString() string { return "" }
func (e *endpointAddr) DstToString() string { return e.dst.String() }
func (e *endpointAddr) DstToBytes() []byte  { b, _ := e.dst.MarshalBinary(); return b }
func (e *endpointAddr) DstIP() netip.Addr   { return e.dst.Addr() }
func (e *endpointAddr) SrcIP() netip.Addr   { return netip.Addr{} }
