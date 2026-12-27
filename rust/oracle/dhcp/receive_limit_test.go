package main

import (
	"net"
	"testing"
	"time"

	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv4/server4"
	"github.com/stretchr/testify/require"
)

// packetConnProbe captures the size of the buffer passed by the actual Go
// server4 receive loop.  The packet itself is intentionally larger than that
// buffer; no kernel socket or privileged DHCP port is involved.
type packetConnProbe struct {
	net.PacketConn
	packet    []byte
	readSize  int
	readCalls int
}

func (c *packetConnProbe) ReadFrom(p []byte) (int, net.Addr, error) {
	c.readCalls++
	c.readSize = len(p)
	if c.readCalls == 1 {
		return copy(p, c.packet), &net.UDPAddr{IP: net.IPv4zero, Port: 68}, nil
	}

	return 0, nil, net.ErrClosed
}

func (*packetConnProbe) WriteTo(p []byte, _ net.Addr) (int, error) { return len(p), nil }
func (*packetConnProbe) Close() error                              { return nil }
func (*packetConnProbe) LocalAddr() net.Addr                       { return &net.UDPAddr{} }
func (*packetConnProbe) SetDeadline(time.Time) error               { return nil }

func TestGoDHCPv4ServerUses4096ByteReceiveBuffer(t *testing.T) {
	conn := &packetConnProbe{packet: make([]byte, 1<<16)}
	server, err := server4.NewServer("oracle0", nil, func(net.PacketConn, net.Addr, *dhcpv4.DHCPv4) {}, server4.WithConn(conn))
	require.NoError(t, err)

	require.ErrorIs(t, server.Serve(), net.ErrClosed)
	require.Equal(t, 4096, conn.readSize)
	require.Equal(t, 2, conn.readCalls)
}
