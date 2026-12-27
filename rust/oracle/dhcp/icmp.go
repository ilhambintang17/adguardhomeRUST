package main

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"os"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/golibs/testutil/faketime"
	"golang.org/x/net/icmp"
)

// icmpRead is one scripted result of reading the fake ICMP connection.
type icmpRead struct {
	Data []byte `json:"data"`
	// PeerType is "udp", "ip" or "unix".
	PeerType string     `json:"peer_type"`
	Peer     netip.Addr `json:"peer"`
	// Error is "deadline" or any other text.
	Error string `json:"error"`
}

// icmpScript scripts the dialer and connection of an [dhcpsvc.ICMPAddressChecker].
// Once reads are exhausted, reading fails with a deadline error.
type icmpScript struct {
	IP         netip.Addr `json:"ip"`
	DialError  string     `json:"dial_error"`
	WriteError string     `json:"write_error"`
	CloseError string     `json:"close_error"`
	Reads      []icmpRead `json:"reads"`
}

type icmpResult struct {
	Available bool   `json:"available"`
	Error     string `json:"error,omitempty"`
	// Type and Seq describe the echo request.  Its ID is random.
	Dest     string `json:"dest,omitempty"`
	Type     string `json:"type,omitempty"`
	Seq      int    `json:"seq,omitempty"`
	Deadline string `json:"deadline,omitempty"`
	Reads    int    `json:"reads"`
	Closed   bool   `json:"closed"`
}

type icmpConn struct {
	net.PacketConn
	script *icmpScript
	res    *icmpResult
}

func (c *icmpConn) Dial(_ context.Context, ip netip.Addr) (net.PacketConn, net.Addr, error) {
	if c.script.DialError != "" {
		return nil, nil, errors.New(c.script.DialError)
	}

	return c, net.UDPAddrFromAddrPort(netip.AddrPortFrom(ip, 0)), nil
}

func (c *icmpConn) SetDeadline(t time.Time) error {
	c.res.Deadline = t.UTC().Format(time.RFC3339Nano)

	return nil
}

func (c *icmpConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.script.WriteError != "" {
		return 0, errors.New(c.script.WriteError)
	}

	proto := 1
	if c.script.IP.Is6() {
		proto = 58
	}
	msg, err := icmp.ParseMessage(proto, p)
	if err != nil {
		return 0, err
	}
	echo, ok := msg.Body.(*icmp.Echo)
	if !ok {
		return 0, errors.New("request is not an echo")
	}
	c.res.Dest, c.res.Seq = addr.String(), echo.Seq
	switch t := msg.Type.(type) {
	case interface{ String() string }:
		c.res.Type = t.String()
	}

	return len(p), nil
}

func (c *icmpConn) ReadFrom(p []byte) (int, net.Addr, error) {
	if c.res.Reads >= len(c.script.Reads) {
		return 0, nil, os.ErrDeadlineExceeded
	}

	r := c.script.Reads[c.res.Reads]
	c.res.Reads++
	switch r.Error {
	case "":
	case "deadline":
		return 0, nil, os.ErrDeadlineExceeded
	default:
		return 0, nil, errors.New(r.Error)
	}

	var peer net.Addr
	switch r.PeerType {
	case "ip":
		peer = &net.IPAddr{IP: r.Peer.AsSlice()}
	case "unix":
		peer = &net.UnixAddr{Name: "peer", Net: "unix"}
	default:
		peer = net.UDPAddrFromAddrPort(netip.AddrPortFrom(r.Peer, 0))
	}

	return copy(p, r.Data), peer, nil
}

func (c *icmpConn) Close() error {
	c.res.Closed = true
	if c.script.CloseError != "" {
		return errors.New(c.script.CloseError)
	}

	return nil
}

// executeICMP runs the Go address checker against the script.  No socket is
// opened.
func executeICMP(ctx context.Context, script *icmpScript) (res icmpResult, err error) {
	if script == nil || !script.IP.IsValid() {
		return res, errors.New("icmp_check needs an ip")
	}

	chk := dhcpsvc.NewICMPAddressChecker(&dhcpsvc.ICMPAddressCheckerConfig{
		Clock: &faketime.Clock{OnNow: func() time.Time {
			return time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)
		}},
		Dialer:  &icmpConn{script: script, res: &res},
		Logger:  logger,
		Timeout: time.Second,
	})
	res.Available, err = chk.IsAvailable(ctx, script.IP)
	if err != nil {
		res.Error = err.Error()
	}

	return res, nil
}
