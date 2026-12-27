package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/net/icmp"
	"golang.org/x/net/ipv4"
)

// The cases below drive internal/dhcpsvc, which the application does not run
// yet.

type serviceReply struct {
	Header  string   `json:"header"`
	Options []string `json:"options"`
}

type serviceResult struct {
	Replies []*serviceReply `json:"replies"`
	Leases  []string        `json:"leases"`
	File    string          `json:"file"`
	Errors  [][]string      `json:"errors"`
	Actions []answer        `json:"actions,omitempty"`
	Lookups []lookupResult  `json:"lookups,omitempty"`
	Checks  []netip.Addr    `json:"address_checks,omitempty"`
}

func serviceReplyOf(t *testing.T, frame []byte) (r *serviceReply) {
	t.Helper()
	if frame == nil {
		return nil
	}

	pkt := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
	eth := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	udp := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	r = &serviceReply{}
	switch ip := pkt.NetworkLayer().(type) {
	case *layers.IPv4:
		r.Header = fmt.Sprintf("%s>%s %s:%d>%s:%d", eth.SrcMAC, eth.DstMAC, ip.SrcIP, udp.SrcPort, ip.DstIP, udp.DstPort)
	case *layers.IPv6:
		r.Header = fmt.Sprintf("%s>%s [%s]:%d>[%s]:%d", eth.SrcMAC, eth.DstMAC, ip.SrcIP, udp.SrcPort, ip.DstIP, udp.DstPort)
	}
	if d, ok := pkt.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4); ok {
		r.Header += fmt.Sprintf(
			" op=%s xid=%#x flags=%#04x ciaddr=%s yiaddr=%s giaddr=%s chaddr=%s",
			d.Operation, d.Xid, d.Flags, d.ClientIP, d.YourClientIP, d.RelayAgentIP, d.ClientHWAddr,
		)
		for _, o := range d.Options {
			r.Options = append(r.Options, fmt.Sprintf("%d:%x", o.Type, o.Data))
		}
	}
	if d, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6); ok {
		r.Header += fmt.Sprintf(" %s xid=%x", d.MsgType, d.TransactionID)
		for _, o := range d.Options {
			r.Options = append(r.Options, fmt.Sprintf("%d:%x", o.Code, o.Data))
		}
	}

	return r
}

func runService(t *testing.T, req request) (res serviceResult) {
	t.Helper()

	answered := ask(t, req)
	require.Empty(t, answered.Err)
	got := decodeFrameResult(t, answered)
	for _, frame := range got.Responses {
		res.Replies = append(res.Replies, serviceReplyOf(t, frame))
	}
	for _, l := range got.Leases {
		res.Leases = append(res.Leases, fmt.Sprintf(
			"%s %q %s static=%t expiry=%s",
			l.IP, l.Hostname, l.HWAddr, l.IsStatic, l.Expiry.UTC().Format(time.RFC3339),
		))
	}
	res.File, res.Errors, res.Actions = string(got.File), got.Errors, got.Actions
	res.Lookups, res.Checks = got.Lookups, got.AddressChecks

	return res
}

// serviceCases run under the fixed clock 2025-01-01T01:01:01Z.
func serviceCases(t *testing.T) (cases map[string]request) {
	ip4 := netip.MustParseAddr("192.0.2.120")
	ip6 := netip.MustParseAddr("2001:db8::100")
	other6 := netip.MustParseAddr("2001:db8::101")
	future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC)
	otherMAC := net.HardwareAddr{0x02, 0, 0, 0, 0, 9}

	v6Lease := &dhcpsvc.Lease{IP: ip6, Expiry: future, Hostname: "dyn6", HWAddr: frameClientMAC}
	cases = map[string]request{}
	for name, f := range map[string]struct {
		typ    layers.DHCPv6MsgType
		server bool
	}{
		"request": {typ: layers.DHCPv6MsgTypeRequest, server: true},
		"confirm": {typ: layers.DHCPv6MsgTypeConfirm},
		"info":    {typ: layers.DHCPv6MsgTypeInformationRequest},
		"renew":   {typ: layers.DHCPv6MsgTypeRenew, server: true},
		"rebind":  {typ: layers.DHCPv6MsgTypeRebind},
		"release": {typ: layers.DHCPv6MsgTypeRelease, server: true},
		"decline": {typ: layers.DHCPv6MsgTypeDecline, server: true},
	} {
		addr := ip6
		if f.typ == layers.DHCPv6MsgTypeInformationRequest {
			addr = netip.Addr{}
		}
		frame := newDHCPFrame6(t, f.typ, addr, f.server)
		cases["v6_"+name+"_without_leases"] = request{Op: "v6_frame", Frame: frame}
		cases["v6_"+name+"_with_lease"] = request{Op: "v6_frame", Frame: frame, InitialLeases: []*dhcpsvc.Lease{v6Lease}}
	}

	v4Static := &dhcpsvc.Lease{IP: ip4, Hostname: "static-client", HWAddr: frameClientMAC, IsStatic: true}
	v4Dynamic := &dhcpsvc.Lease{IP: ip4, Expiry: future, Hostname: "dyn4", HWAddr: frameClientMAC}
	v4Expired := &dhcpsvc.Lease{IP: ip4, Expiry: past, Hostname: "old4", HWAddr: frameClientMAC}
	reboot := func(requested netip.Addr, ciaddr netip.Addr) []byte {
		return newDHCPFrame4(t, layers.DHCPMsgTypeRequest, ciaddr, requested, netip.Addr{}, netip.Addr{}, "")
	}
	for name, c := range map[string]struct {
		lease  *dhcpsvc.Lease
		frame  []byte
		silent bool
	}{
		"static":       {lease: v4Static, frame: reboot(ip4, netip.Addr{})},
		"dynamic":      {lease: v4Dynamic, frame: reboot(ip4, netip.Addr{})},
		"expired":      {lease: v4Expired, frame: reboot(ip4, netip.Addr{})},
		"wrong_subnet": {lease: v4Dynamic, frame: reboot(netip.MustParseAddr("198.51.100.5"), netip.Addr{})},
		"mismatch":     {lease: v4Dynamic, frame: reboot(ip4.Next(), netip.Addr{})},
		"no_lease":     {frame: reboot(ip4, netip.Addr{}), silent: true},
		"ciaddr":       {lease: v4Dynamic, frame: reboot(ip4, ip4), silent: true},
	} {
		req := request{Op: "v4_frame", Frame: c.frame, NoResponse: []bool{c.silent}}
		if c.lease != nil {
			req.InitialLeases = []*dhcpsvc.Lease{c.lease}
		}
		cases["v4_init_reboot_"+name] = req
	}

	// The NAK for a mismatch from a client without the broadcast flag.
	noBroadcast := remarshal4(t, reboot(ip4.Next(), netip.Addr{}), func(d *layers.DHCPv4) { d.Flags = 0 })
	cases["v4_init_reboot_mismatch_no_broadcast"] = request{
		Op: "v4_frame", Frame: noBroadcast, InitialLeases: []*dhcpsvc.Lease{v4Dynamic},
	}

	discover4 := newDiscoverFrame4(t)
	cases["v4_discover_after_reset"] = request{
		Op: "v4_frame", Frames: [][]byte{discover4, discover4},
		InitialLeases: []*dhcpsvc.Lease{v4Static},
		Actions:       []frameAction{{BeforeFrame: 1, step: step{Op: "reset"}}},
	}
	moved := v4Static.Clone()
	moved.IP = netip.MustParseAddr("192.0.2.130")
	cases["v4_discover_moved_lease"] = request{
		Op: "v4_frame", Frames: [][]byte{discover4, discover4},
		InitialLeases: []*dhcpsvc.Lease{v4Static},
		Actions:       []frameAction{{BeforeFrame: 1, step: step{Op: "update", Lease: moved}}},
	}
	// After the decline another client may take the freed hostname.
	decline := newDHCPFrame4(t, layers.DHCPMsgTypeDecline, netip.Addr{}, ip4, netip.Addr{}, netip.Addr{}, "")
	cases["v4_decline_releases_hostname"] = request{
		Op:            "v4_frame",
		Frame:         decline,
		NoResponse:    []bool{true},
		InitialLeases: []*dhcpsvc.Lease{v4Dynamic},
		Lookups:       []lookupQuery{{IP: ip4, Host: "dyn4"}},
	}
	cases["v4_decline_then_hostname_reused"] = request{
		Op:            "v4_frame",
		Frames:        [][]byte{decline, decline},
		NoResponse:    []bool{true, true},
		InitialLeases: []*dhcpsvc.Lease{v4Dynamic},
		Actions: []frameAction{{BeforeFrame: 1, step: step{Op: "add", Lease: &dhcpsvc.Lease{
			IP: ip4.Next(), Hostname: "dyn4", HWAddr: otherMAC, IsStatic: true,
		}}}},
		Lookups: []lookupQuery{{IP: ip4.Next(), Host: "dyn4"}},
	}
	cases["v4_expired_reclaimed"] = request{
		Op: "v4_frame", Frame: discover4,
		RangeStart: ip4,
		RangeEnd:   ip4.Next(),
		InitialLeases: []*dhcpsvc.Lease{
			{IP: ip4, Expiry: past, Hostname: "expired", HWAddr: otherMAC},
			{IP: ip4.Next(), Expiry: future, Hostname: "active", HWAddr: net.HardwareAddr{2, 0, 0, 0, 0, 8}},
		},
	}
	solicit := newDHCPFrame6(t, layers.DHCPv6MsgTypeSolicit, ip6, false)
	cases["v6_expired_reclaimed"] = request{
		Op: "v6_frame", Frame: solicit,
		RangeStart: ip6,
		RangeEnd:   other6,
		InitialLeases: []*dhcpsvc.Lease{
			{IP: ip6, Expiry: past, Hostname: "expired", HWAddr: otherMAC},
			{IP: other6, Expiry: future, Hostname: "active", HWAddr: net.HardwareAddr{2, 0, 0, 0, 0, 8}},
		},
	}
	// The two-address range of the Go exhaustion test.
	cases["v6_solicit_exhausted_two_addresses"] = request{
		Op: "v6_frame", Frame: solicit,
		RangeStart: netip.MustParseAddr("2001:db8::fe"),
		RangeEnd:   netip.MustParseAddr("2001:db8::ff"),
		InitialLeases: []*dhcpsvc.Lease{
			{IP: netip.MustParseAddr("2001:db8::fe"), Hostname: "a", HWAddr: otherMAC, IsStatic: true},
			{IP: netip.MustParseAddr("2001:db8::ff"), Hostname: "b", HWAddr: net.HardwareAddr{2, 0, 0, 0, 0, 8}, IsStatic: true},
		},
	}
	rapid := cases["v6_solicit_exhausted_two_addresses"]
	rapid.Frame = newSolicitFrame6(t)
	cases["v6_solicit_exhausted_two_addresses_rapid_commit"] = rapid
	cases["v6_rapid_commit_then_request"] = request{
		Op: "v6_frame", Frames: [][]byte{newSolicitFrame6(t), newDHCPFrame6(t, layers.DHCPv6MsgTypeRequest, ip6, true)},
	}
	// Parameter request list and client identifier, without the broadcast flag.
	params := newParameterRequestFrame4(t, []byte{1, 3, 6, 15, 26, 28}, []byte{1, 0, 0, 0x5e, 0, 0x53, 1})
	cases["v4_parameter_request_list"] = request{Op: "v4_frame", Frame: params}
	cases["v4_parameter_request_list_custom_and_deleted"] = request{
		Op: "v4_frame", Frame: params,
		V4Options: []frameV4Option{
			{Code: layers.DHCPOptDomainName, Data: []byte("example.test")},
			{Code: layers.DHCPOptRouter},
		},
	}
	// Silence caused by a failure is told apart by the logged error.
	cases["v4_discover_exhausted"] = request{
		Op: "v4_frame", Frame: discover4, NoResponse: []bool{true},
		RangeStart: ip4,
		RangeEnd:   ip4.Next(),
		InitialLeases: []*dhcpsvc.Lease{
			{IP: ip4, Hostname: "a", HWAddr: otherMAC, IsStatic: true},
			{IP: ip4.Next(), Hostname: "b", HWAddr: net.HardwareAddr{2, 0, 0, 0, 0, 8}, IsStatic: true},
		},
	}
	cases["v4_bad_hardware_address"] = request{
		Op:         "v4_frame",
		Frame:      newDiscoverFrame4WithHardware(t, frameClientMAC, net.HardwareAddr{0}, 1),
		NoResponse: []bool{true},
	}

	return cases
}

// remarshal4 rebuilds a DHCPv4 frame after change.
func remarshal4(t *testing.T, frame []byte, change func(d *layers.DHCPv4)) []byte {
	t.Helper()

	pkt := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
	eth := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
	udp := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	dhcp := requireDHCPv4(t, pkt)
	change(dhcp)
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(
		buf,
		gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		eth, ip, udp, dhcp,
	))

	return buf.Bytes()
}

func newParameterRequestFrame4(t *testing.T, params, clientID []byte) []byte {
	t.Helper()

	return remarshal4(t, newDiscoverFrame4(t), func(d *layers.DHCPv4) {
		d.Options = append(
			d.Options,
			layers.NewDHCPOption(layers.DHCPOptParamsRequest, params),
			layers.NewDHCPOption(layers.DHCPOptClientID, clientID),
		)
	})
}

func TestServiceOracleReplies(t *testing.T) {
	const golden = "testdata/service.golden.json"

	got := map[string]serviceResult{}
	for name, req := range serviceCases(t) {
		got[name] = runService(t, req)
	}
	data, err := json.MarshalIndent(got, "", " ")
	require.NoError(t, err)
	data = append(data, '\n')

	if *updateGolden {
		require.NoError(t, os.WriteFile(golden, data, 0o644))
	}
	want, err := os.ReadFile(golden)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(data))
}

func TestCanonicalDB(t *testing.T) {
	lease := func(ip, host string) dbFileLease {
		return dbFileLease{IP: netip.MustParseAddr(ip), Hostname: host, HWAddr: "02:00:00:00:00:01", IsStatic: true}
	}
	encode := func(l ...dbFileLease) []byte {
		data, err := encodeDB(&dbFile{Leases: l, Version: 1})
		require.NoError(t, err)

		return data
	}
	a, b, c := lease("192.0.2.2", ""), lease("192.0.2.3", ""), lease("192.0.2.1", "z")

	got, err := canonicalDB(encode(b, a, c))
	require.NoError(t, err)
	assert.Equal(t, string(encode(a, b, c)), string(got))

	// The order of different hostnames is not repaired.
	got, err = canonicalDB(encode(c, a))
	require.NoError(t, err)
	assert.Equal(t, string(encode(c, a)), string(got))

	_, err = canonicalDB([]byte(strings.TrimSpace(string(encode(a)))))
	assert.Error(t, err)
}

func TestICMPCheckerOracle(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.100")
	echo := func(typ icmp.Type, seq int) []byte {
		data, err := (&icmp.Message{Type: typ, Body: &icmp.Echo{ID: 0x1234, Seq: seq}}).Marshal(nil)
		require.NoError(t, err)

		return data
	}
	reply := echo(ipv4.ICMPTypeEchoReply, 1)
	from := func(data []byte, typ string, peer netip.Addr) icmpRead {
		return icmpRead{Data: data, PeerType: typ, Peer: peer}
	}

	for name, tc := range map[string]struct {
		script    icmpScript
		available bool
		err       string
		reads     int
	}{
		"reply_udp":    {script: icmpScript{Reads: []icmpRead{from(reply, "udp", ip)}}, reads: 1},
		"reply_ipaddr": {script: icmpScript{Reads: []icmpRead{from(reply, "ip", ip)}}, reads: 1},
		"unrelated_then_reply": {script: icmpScript{Reads: []icmpRead{
			from([]byte{0xff}, "udp", ip),
			from(echo(ipv4.ICMPTypeTimeExceeded, 1), "udp", ip),
			from(echo(ipv4.ICMPTypeEchoReply, 2), "udp", ip),
			from(reply, "udp", ip),
		}}, reads: 4},
		"other_peer":   {script: icmpScript{Reads: []icmpRead{from(reply, "udp", ip.Next())}}, available: true, reads: 1},
		"unknown_peer": {script: icmpScript{Reads: []icmpRead{from(reply, "unix", ip)}}, available: true, reads: 1},
		"no_reply":     {available: true},
		"read_error": {
			script: icmpScript{Reads: []icmpRead{{Error: "boom"}}},
			err:    "reading echo reply: boom",
			reads:  1,
		},
		"write_error":             {script: icmpScript{WriteError: "boom"}, err: "writing echo request: boom"},
		"dial_error":              {script: icmpScript{DialError: "boom"}, err: "dialing icmp: boom"},
		"close_error_after_reply": {script: icmpScript{CloseError: "boom", Reads: []icmpRead{from(reply, "udp", ip)}}, reads: 1},
		"close_error_no_reply":    {script: icmpScript{CloseError: "boom"}, available: true},
	} {
		t.Run(name, func(t *testing.T) {
			script := tc.script
			script.IP = ip
			res := ask(t, request{Op: "icmp_check", ICMP: &script})
			require.Empty(t, res.Err)
			var got icmpResult
			require.NoError(t, json.Unmarshal(res.OK, &got))

			want := icmpResult{Available: tc.available, Error: tc.err, Reads: tc.reads}
			if script.DialError == "" {
				want.Closed, want.Deadline = true, "2025-01-01T01:01:02Z"
				if script.WriteError == "" {
					want.Dest, want.Type, want.Seq = "192.0.2.100:0", "echo", 1
				}
			}
			assert.Equal(t, want, got)
		})
	}
}
