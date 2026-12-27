package main

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var frameClientMAC = net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}

func TestDHCPv4FrameOracle(t *testing.T) {
	res := ask(t, request{Op: "v4_frame", Frames: [][]byte{
		newDiscoverFrame4(t),
		newRequestFrame4(t),
	}})
	require.Empty(t, res.Err)

	var got frameResult
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Responses, 2)
	require.NotEmpty(t, got.File)

	for i, wantType := range []layers.DHCPMsgType{layers.DHCPMsgTypeOffer, layers.DHCPMsgTypeAck} {
		pkt := gopacket.NewPacket(got.Responses[i], layers.LinkTypeEthernet, gopacket.Default)
		dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4)
		require.True(t, ok, "response must contain DHCPv4")
		require.Equal(t, wantType, dhcpMessageType4(t, dhcp))
		require.Equal(t, netip.MustParseAddr("192.0.2.100").AsSlice(), []byte(dhcp.YourClientIP))
	}
	require.Len(t, got.Leases, 1)
	require.Equal(t, netip.MustParseAddr("192.0.2.100"), got.Leases[0].IP)
}

func TestDHCPv6FrameOracle(t *testing.T) {
	res := ask(t, request{Op: "v6_frame", Frame: newSolicitFrame6(t)})
	require.Empty(t, res.Err)

	var got frameResult
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Responses, 1)
	require.NotEmpty(t, got.File)

	pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
	dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
	require.True(t, ok, "response must contain DHCPv6")
	require.Equal(t, layers.DHCPv6MsgTypeReply, dhcp.MsgType)
	serverMAC, err := net.ParseMAC(frameServerMAC)
	require.NoError(t, err)
	wantOptions := layers.DHCPv6Options{
		layers.NewDHCPv6Option(layers.DHCPv6OptServerID, (&layers.DHCPv6DUID{
			Type:             layers.DHCPv6DUIDTypeLL,
			HardwareType:     []byte{0, 1},
			LinkLayerAddress: serverMAC,
		}).Encode()),
		layers.NewDHCPv6Option(layers.DHCPv6OptClientID, (&layers.DHCPv6DUID{
			Type:             layers.DHCPv6DUIDTypeLL,
			HardwareType:     []byte{0, 1},
			LinkLayerAddress: frameClientMAC,
		}).Encode()),
		(dhcpsvc.IANAOption{
			ID: 1,
			T1: 12 * time.Hour,
			T2: 24 * time.Hour * 4 / 5,
			Nested: []dhcpsvc.IAAddrOption{{
				Addr:              netip.MustParseAddr("2001:db8::100"),
				PreferredLifetime: 24 * time.Hour,
				ValidLifetime:     24 * time.Hour,
			}},
		}).Encode(),
		layers.NewDHCPv6Option(layers.DHCPv6OptPreference, []byte{0}),
		layers.NewDHCPv6Option(
			layers.DHCPv6OptSolMaxRt,
			binary.BigEndian.AppendUint32(nil, uint32(dhcpsvc.DefaultSolMaxRT.Seconds())),
		),
		layers.NewDHCPv6Option(layers.DHCPv6OptRapidCommit, []byte{}),
	}
	require.Equal(t, wantOptions, dhcp.Options)
	require.Len(t, got.Leases, 1)
	require.Equal(t, netip.MustParseAddr("2001:db8::100"), got.Leases[0].IP)
}

func TestDHCPv4FrameOracleLeaseTransitions(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	ip := netip.MustParseAddr("192.0.2.100")
	lease := &dhcpsvc.Lease{
		IP:       ip,
		Expiry:   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		Hostname: "dhcp-client",
		HWAddr:   mac,
	}

	t.Run("renew_ack", func(t *testing.T) {
		res := ask(t, request{Op: "v4_frame", Frame: newDHCPFrame4(t, layers.DHCPMsgTypeRequest, ip, netip.Addr{}, netip.Addr{}, netip.Addr{}, ""), InitialLeases: []*dhcpsvc.Lease{lease}})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assertMessageType4(t, got.Responses[0], layers.DHCPMsgTypeAck)
		require.Len(t, got.Leases, 1)
		assert.Equal(t, ip, got.Leases[0].IP)
		assert.Equal(t, time.Date(2025, 1, 2, 1, 1, 1, 0, time.UTC), got.Leases[0].Expiry)
	})

	t.Run("release_no_reply", func(t *testing.T) {
		res := ask(t, request{
			Op: "v4_frame", Frame: newDHCPFrame4(t, layers.DHCPMsgTypeRelease, ip, netip.Addr{}, netip.Addr{}, netip.Addr{}, ""),
			NoResponse: []bool{true}, InitialLeases: []*dhcpsvc.Lease{lease},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assert.Nil(t, got.Responses[0])
		assert.Empty(t, got.Leases)
		assert.NotContains(t, string(got.File), `"ip": "192.0.2.100"`)
	})

	t.Run("decline_blocks_address_without_reply", func(t *testing.T) {
		res := ask(t, request{
			Op: "v4_frame", Frame: newDHCPFrame4(t, layers.DHCPMsgTypeDecline, netip.Addr{}, ip, netip.Addr{}, netip.Addr{}, ""),
			NoResponse: []bool{true}, InitialLeases: []*dhcpsvc.Lease{lease},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assert.Nil(t, got.Responses[0])
		assert.Empty(t, got.Leases)
		assert.Contains(t, string(got.File), `"mac": "00:00:00:00:00:00"`)
		assert.Contains(t, string(got.File), `"ip": "192.0.2.100"`)
	})

	t.Run("selecting_request_nak", func(t *testing.T) {
		badIP := netip.MustParseAddr("192.0.2.250")
		res := ask(t, request{Op: "v4_frame", Frame: newDHCPFrame4(t, layers.DHCPMsgTypeRequest, netip.Addr{}, badIP, netip.MustParseAddr("192.0.2.2"), netip.Addr{}, "")})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assertMessageType4(t, got.Responses[0], layers.DHCPMsgTypeNak)
		assert.Empty(t, got.Leases)
	})

	t.Run("relay_and_custom_server_option", func(t *testing.T) {
		domain := []byte("example.test")
		res := ask(t, request{
			Op:            "v4_frame",
			Frame:         newDHCPFrame4(t, layers.DHCPMsgTypeRequest, ip, netip.Addr{}, netip.Addr{}, netip.MustParseAddr("192.0.2.254"), "dhcp-client"),
			InitialLeases: []*dhcpsvc.Lease{lease},
			V4Options:     []frameV4Option{{Code: layers.DHCPOpt(15), Data: domain}},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
		dhcp := requireDHCPv4(t, pkt)
		assert.Equal(t, layers.DHCPMsgTypeAck, dhcpMessageType4(t, dhcp))
		assertDHCPv4Option(t, dhcp, layers.DHCPOpt(15), domain)
		ipLayer := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
		assert.Equal(t, netip.MustParseAddr("192.0.2.254").AsSlice(), []byte(ipLayer.DstIP))
	})
}

func TestDHCPv6FrameOracleLeaseTransitions(t *testing.T) {
	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	ip := netip.MustParseAddr("2001:db8::100")
	lease := &dhcpsvc.Lease{
		IP:       ip,
		Expiry:   time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		Hostname: "dhcp6-client",
		HWAddr:   mac,
	}

	for _, tc := range []struct {
		name   string
		typ    layers.DHCPv6MsgType
		server bool
	}{
		{name: "renew", typ: layers.DHCPv6MsgTypeRenew, server: true},
		{name: "rebind", typ: layers.DHCPv6MsgTypeRebind},
		{name: "release", typ: layers.DHCPv6MsgTypeRelease, server: true},
		{name: "decline", typ: layers.DHCPv6MsgTypeDecline, server: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{
				Op: "v6_frame", Frame: newDHCPFrame6(t, tc.typ, ip, tc.server),
				InitialLeases: []*dhcpsvc.Lease{lease},
			})
			require.Empty(t, res.Err)
			got := decodeFrameResult(t, res)
			require.Len(t, got.Responses, 1)
			assert.NotNil(t, got.Responses[0])
			pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
			dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
			require.True(t, ok, "response must contain DHCPv6")
			assert.Equal(t, layers.DHCPv6MsgTypeReply, dhcp.MsgType)
			if tc.typ == layers.DHCPv6MsgTypeRelease {
				assert.Empty(t, got.Leases)
			}
			if tc.typ == layers.DHCPv6MsgTypeDecline {
				assert.Empty(t, got.Leases)
				assert.Contains(t, string(got.File), `"mac": "00:00:00:00:00:00"`)
				assert.Contains(t, string(got.File), `"ip": "2001:db8::100"`)
			}
		})
	}

	t.Run("custom_server_option", func(t *testing.T) {
		dns := netip.MustParseAddr("2001:db8::53").AsSlice()
		res := ask(t, request{
			Op: "v6_frame", Frame: newDHCPFrame6(t, layers.DHCPv6MsgTypeRenew, ip, true),
			InitialLeases: []*dhcpsvc.Lease{lease},
			V6Options:     []frameV6Option{{Code: layers.DHCPv6OptDNSServers, Data: dns}},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
		dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
		require.True(t, ok)
		assertDHCPv6Option(t, dhcp, layers.DHCPv6OptDNSServers, dns)
	})
}

func TestDHCPv6ServiceEdgeOracle(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::100")
	otherIP := netip.MustParseAddr("2001:db8::101")
	mac := net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0x01}
	future := time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC)
	past := time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC)

	t.Run("renew_static_keeps_static_lease", func(t *testing.T) {
		lease := &dhcpsvc.Lease{IP: ip, Hostname: "static-v6", HWAddr: mac, IsStatic: true}
		res := ask(t, request{
			Op:            "v6_frame",
			Frame:         newDHCPFrame6(t, layers.DHCPv6MsgTypeRenew, ip, true),
			InitialLeases: []*dhcpsvc.Lease{lease},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		require.NotNil(t, got.Responses[0])
		require.Len(t, got.Leases, 1)
		assert.True(t, got.Leases[0].IsStatic)
		assert.True(t, got.Leases[0].Expiry.IsZero())
	})

	t.Run("renew_expired_dynamic_lease_extends_expiry", func(t *testing.T) {
		lease := &dhcpsvc.Lease{IP: ip, Expiry: past, Hostname: "expired-v6", HWAddr: mac}
		res := ask(t, request{
			Op:            "v6_frame",
			Frame:         newDHCPFrame6(t, layers.DHCPv6MsgTypeRenew, ip, true),
			InitialLeases: []*dhcpsvc.Lease{lease},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		require.NotNil(t, got.Responses[0])
		require.Len(t, got.Leases, 1)
		assert.Equal(t, time.Date(2025, 1, 2, 1, 1, 1, 0, time.UTC), got.Leases[0].Expiry)
		pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
		dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
		require.True(t, ok)
		require.Equal(t, layers.DHCPv6MsgTypeReply, dhcp.MsgType)
		var iana []byte
		for _, option := range dhcp.Options {
			if option.Code == layers.DHCPv6OptIANA {
				iana = option.Data
				break
			}
		}
		require.NotEmpty(t, iana)
		assert.Greater(t, len(iana), 12)
	})

	t.Run("renew_handles_only_first_ia_na", func(t *testing.T) {
		frame := remarshal6(t, newDHCPFrame6(t, layers.DHCPv6MsgTypeRenew, ip, true), func(dhcp *layers.DHCPv6) {
			dhcp.Options = append(dhcp.Options, (dhcpsvc.IANAOption{
				ID: 2, Nested: []dhcpsvc.IAAddrOption{{Addr: otherIP}},
			}).Encode())
		})
		lease := &dhcpsvc.Lease{IP: ip, Expiry: future, Hostname: "client-v6", HWAddr: mac}
		res := ask(t, request{Op: "v6_frame", Frame: frame, InitialLeases: []*dhcpsvc.Lease{lease}})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
		dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
		require.True(t, ok)
		var iaCount int
		for _, option := range dhcp.Options {
			if option.Code == layers.DHCPv6OptIANA {
				iaCount++
				assert.Equal(t, uint32(1), binary.BigEndian.Uint32(option.Data[:4]))
			}
		}
		assert.Equal(t, 1, iaCount)
	})

	t.Run("message_specific_server_id_mismatch_is_rejected", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			typ  layers.DHCPv6MsgType
			addr netip.Addr
		}{
			{name: "request", typ: layers.DHCPv6MsgTypeRequest, addr: ip},
			{name: "renew", typ: layers.DHCPv6MsgTypeRenew, addr: ip},
			{name: "rebind", typ: layers.DHCPv6MsgTypeRebind, addr: ip},
			{name: "release", typ: layers.DHCPv6MsgTypeRelease, addr: ip},
			{name: "decline", typ: layers.DHCPv6MsgTypeDecline, addr: ip},
			{name: "information_request", typ: layers.DHCPv6MsgTypeInformationRequest},
		} {
			t.Run(tc.name, func(t *testing.T) {
				frame := remarshal6(t, newDHCPFrame6(t, tc.typ, tc.addr, true), func(dhcp *layers.DHCPv6) {
					for i := range dhcp.Options {
						if dhcp.Options[i].Code == layers.DHCPv6OptServerID {
							dhcp.Options[i].Data = (&layers.DHCPv6DUID{
								Type: layers.DHCPv6DUIDTypeLL, HardwareType: []byte{0, 1},
								LinkLayerAddress: net.HardwareAddr{0x02, 0, 0, 0, 0, 0x7f},
							}).Encode()
						}
					}
				})
				leases := []*dhcpsvc.Lease{{IP: ip, Expiry: future, Hostname: "client-v6", HWAddr: mac}}
				res := ask(t, request{Op: "v6_frame", Frame: frame, NoResponse: []bool{true}, InitialLeases: leases})
				require.Empty(t, res.Err)
				got := decodeFrameResult(t, res)
				require.Len(t, got.Responses, 1)
				assert.Nil(t, got.Responses[0])
				require.NotEmpty(t, got.Errors)
			})
		}
	})
}

func TestDHCPv6FrameOracleRequestFlows(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::100")
	for _, tc := range []struct {
		name    string
		typ     layers.DHCPv6MsgType
		addr    netip.Addr
		server  bool
		wantMsg layers.DHCPv6MsgType
		status  layers.DHCPv6StatusCode
	}{
		{name: "solicit_advertise", typ: layers.DHCPv6MsgTypeSolicit, addr: ip, wantMsg: layers.DHCPv6MsgTypeAdvertise},
		{name: "request_reply", typ: layers.DHCPv6MsgTypeRequest, addr: ip, server: true, wantMsg: layers.DHCPv6MsgTypeReply},
		{name: "request_not_on_link", typ: layers.DHCPv6MsgTypeRequest, addr: netip.MustParseAddr("2001:db9::100"), server: true, wantMsg: layers.DHCPv6MsgTypeReply, status: layers.DHCPv6StatusCodeNotOnLink},
		{name: "confirm_reply", typ: layers.DHCPv6MsgTypeConfirm, addr: ip, wantMsg: layers.DHCPv6MsgTypeReply},
		{name: "information_reply", typ: layers.DHCPv6MsgTypeInformationRequest, wantMsg: layers.DHCPv6MsgTypeReply},
		{name: "renew_no_binding", typ: layers.DHCPv6MsgTypeRenew, addr: ip, server: true, wantMsg: layers.DHCPv6MsgTypeReply, status: layers.DHCPv6StatusCodeNoBinding},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "v6_frame", Frame: newDHCPFrame6(t, tc.typ, tc.addr, tc.server)})
			require.Empty(t, res.Err)
			got := decodeFrameResult(t, res)
			require.Len(t, got.Responses, 1)
			pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
			dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
			require.True(t, ok, "response must contain DHCPv6")
			assert.Equal(t, tc.wantMsg, dhcp.MsgType)
			if tc.status != 0 {
				var iana []byte
				for _, option := range dhcp.Options {
					if option.Code == layers.DHCPv6OptIANA {
						iana = option.Data
						break
					}
				}
				require.NotEmpty(t, iana)
				wantStatus := []byte{0, byte(layers.DHCPv6OptStatusCode), 0, 2, 0, byte(tc.status)}
				assert.True(t, bytes.Contains(iana, wantStatus), "IA_NA response must carry status %d", tc.status)
			}
		})
	}
}

func TestDHCPFrameOracleExpiredLeases(t *testing.T) {
	for _, tc := range []struct {
		name string
		op   string
		ip   netip.Addr
	}{
		{name: "v4", op: "v4_frame", ip: netip.MustParseAddr("192.0.2.103")},
		{name: "v6", op: "v6_frame", ip: netip.MustParseAddr("2001:db8::67")},
	} {
		t.Run(tc.name, func(t *testing.T) {
			lease := &dhcpsvc.Lease{
				IP:       tc.ip,
				Expiry:   time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC),
				Hostname: "expired-lease",
				HWAddr:   net.HardwareAddr{0, 0, 0, 0, 0, 4},
			}
			res := ask(t, request{
				Op:            tc.op,
				Frame:         []byte{0},
				NoResponse:    []bool{true},
				InitialLeases: []*dhcpsvc.Lease{lease},
			})
			require.Empty(t, res.Err)
			got := decodeFrameResult(t, res)
			require.Len(t, got.Responses, 1)
			assert.Nil(t, got.Responses[0])
			assert.Empty(t, got.Leases)
		})
	}
}

func TestDHCPv6FrameOracleSolicitExhausted(t *testing.T) {
	leases := make([]*dhcpsvc.Lease, 0, 256)
	ip := netip.MustParseAddr("2001:db8::100")
	for i := 0; i < 256; i++ {
		leases = append(leases, &dhcpsvc.Lease{
			IP:       ip,
			Hostname: fmt.Sprintf("occupied-%03d", i),
			HWAddr:   net.HardwareAddr{0x02, 0, 0, 0, byte(i >> 8), byte(i)},
			IsStatic: true,
		})
		ip = ip.Next()
	}

	res := ask(t, request{
		Op:            "v6_frame",
		Frame:         newDHCPFrame6(t, layers.DHCPv6MsgTypeSolicit, netip.MustParseAddr("2001:db8::100"), false),
		InitialLeases: leases,
	})
	require.Empty(t, res.Err)
	got := decodeFrameResult(t, res)
	require.Len(t, got.Responses, 1)
	require.Len(t, got.Leases, 256)

	pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
	dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
	require.True(t, ok, "response must contain DHCPv6")
	require.Equal(t, layers.DHCPv6MsgTypeAdvertise, dhcp.MsgType)
	var iana []byte
	for _, option := range dhcp.Options {
		if option.Code == layers.DHCPv6OptIANA {
			iana = option.Data
			break
		}
	}
	require.NotEmpty(t, iana)
	wantStatus := []byte{0, byte(layers.DHCPv6OptStatusCode), 0, 2, 0, byte(layers.DHCPv6StatusCodeNoAddrsAvail)}
	assert.True(t, bytes.Contains(iana, wantStatus), "IA_NA response must report no addresses available")
}

func TestDHCPv6FrameOracleRequestWithSolicit(t *testing.T) {
	ip := netip.MustParseAddr("2001:db8::100")
	res := ask(t, request{Op: "v6_frame", Frames: [][]byte{
		newDHCPFrame6(t, layers.DHCPv6MsgTypeSolicit, ip, false),
		newDHCPFrame6(t, layers.DHCPv6MsgTypeRequest, ip, true),
	}})
	require.Empty(t, res.Err)
	got := decodeFrameResult(t, res)
	require.Len(t, got.Responses, 2)
	require.Len(t, got.Leases, 1)
	require.Equal(t, ip, got.Leases[0].IP)

	for i, want := range []layers.DHCPv6MsgType{layers.DHCPv6MsgTypeAdvertise, layers.DHCPv6MsgTypeReply} {
		pkt := gopacket.NewPacket(got.Responses[i], layers.LinkTypeEthernet, gopacket.Default)
		dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
		require.True(t, ok, "response must contain DHCPv6")
		assert.Equal(t, want, dhcp.MsgType)
	}
}

func TestDHCPv4FrameOracleDiscoverEdgeCases(t *testing.T) {
	t.Run("bad_hardware_address", func(t *testing.T) {
		res := ask(t, request{
			Op:         "v4_frame",
			Frame:      newDiscoverFrame4WithHardware(t, frameClientMAC, net.HardwareAddr{0}, uint8(len(frameClientMAC))),
			NoResponse: []bool{true},
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assert.Nil(t, got.Responses[0])
	})

	t.Run("zero_hardware_address", func(t *testing.T) {
		zero := net.HardwareAddr{0, 0, 0, 0, 0, 0}
		res := ask(t, request{Op: "v4_frame", Frame: newDiscoverFrame4WithHardware(t, zero, zero, uint8(len(zero)))})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assertMessageType4(t, got.Responses[0], layers.DHCPMsgTypeOffer)
	})

	t.Run("expired_lease_reallocated", func(t *testing.T) {
		ip := netip.MustParseAddr("192.0.2.100")
		initial := []*dhcpsvc.Lease{
			{IP: netip.MustParseAddr("192.0.2.101"), Hostname: "static-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 2}, IsStatic: true},
			{IP: netip.MustParseAddr("192.0.2.102"), Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Hostname: "dynamic-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 3}},
			{IP: netip.MustParseAddr("192.0.2.103"), Expiry: time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC), Hostname: "expired-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 4}},
			{IP: netip.MustParseAddr("192.0.2.104"), Expiry: time.Date(2025, 1, 1, 2, 1, 1, 0, time.UTC), Hostname: "renewing-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 6}},
		}
		res := ask(t, request{
			Op:            "v4_frame",
			Frame:         newDiscoverFrame4(t),
			InitialLeases: initial,
		})
		require.Empty(t, res.Err)
		got := decodeFrameResult(t, res)
		require.Len(t, got.Responses, 1)
		assertMessageType4(t, got.Responses[0], layers.DHCPMsgTypeOffer)
		pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
		assert.Equal(t, ip.AsSlice(), []byte(requireDHCPv4(t, pkt).YourClientIP))
		require.Len(t, got.Leases, 3)
	})
}

func TestDHCPv4FrameOracleRequestInitReboot(t *testing.T) {
	ip := netip.MustParseAddr("192.0.2.120")
	lease := &dhcpsvc.Lease{
		IP:       ip,
		Hostname: "static-client",
		HWAddr:   frameClientMAC,
		IsStatic: true,
	}
	res := ask(t, request{
		Op:            "v4_frame",
		Frame:         newDHCPFrame4(t, layers.DHCPMsgTypeRequest, netip.Addr{}, ip, netip.Addr{}, netip.Addr{}, ""),
		InitialLeases: []*dhcpsvc.Lease{lease},
	})
	require.Empty(t, res.Err)
	got := decodeFrameResult(t, res)
	require.Len(t, got.Responses, 1)
	assertMessageType4(t, got.Responses[0], layers.DHCPMsgTypeAck)
	pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
	dhcp := requireDHCPv4(t, pkt)
	wantOptions := layers.DHCPOptions{
		layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
		layers.NewDHCPOption(layers.DHCPOptServerID, netip.MustParseAddr("192.0.2.2").AsSlice()),
		layers.NewDHCPOption(
			layers.DHCPOptLeaseTime,
			binary.BigEndian.AppendUint32(nil, uint32((24*time.Hour).Seconds())),
		),
		layers.NewDHCPOption(layers.DHCPOptHostname, []byte("static-client")),
	}
	require.Equal(t, wantOptions, dhcp.Options)
	require.Len(t, got.Leases, 1)
	assert.Equal(t, ip, got.Leases[0].IP)
}

func TestDHCPv4FrameOracleDiscoverUnavailable(t *testing.T) {
	start := netip.MustParseAddr("192.0.2.100")
	initial := []*dhcpsvc.Lease{
		{IP: netip.MustParseAddr("192.0.2.101"), Hostname: "static-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 2}, IsStatic: true},
		{IP: netip.MustParseAddr("192.0.2.102"), Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC), Hostname: "dynamic-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 3}},
		{IP: netip.MustParseAddr("192.0.2.103"), Expiry: time.Date(2024, 12, 31, 23, 59, 59, 0, time.UTC), Hostname: "expired-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 4}},
		{IP: netip.MustParseAddr("192.0.2.104"), Expiry: time.Date(2025, 1, 1, 2, 1, 1, 0, time.UTC), Hostname: "renewing-client", HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 6}},
	}
	res := ask(t, request{
		Op:                 "v4_frame",
		Frame:              newDiscoverFrame4(t),
		InitialLeases:      initial,
		AddressUnavailable: []netip.Addr{start},
	})
	require.Empty(t, res.Err)
	got := decodeFrameResult(t, res)
	require.Len(t, got.Responses, 1)
	assertMessageType4(t, got.Responses[0], layers.DHCPMsgTypeOffer)
	require.Equal(t, []netip.Addr{start, netip.MustParseAddr("192.0.2.105")}, got.AddressChecks)

	pkt := gopacket.NewPacket(got.Responses[0], layers.LinkTypeEthernet, gopacket.Default)
	dhcp := requireDHCPv4(t, pkt)
	assert.Equal(t, netip.MustParseAddr("192.0.2.105").AsSlice(), []byte(dhcp.YourClientIP))
	assert.Contains(t, string(got.File), `"ip": "192.0.2.100"`)
	assert.Contains(t, string(got.File), `"mac": "00:00:00:00:00:00"`)
}

func newDHCPFrame4(
	t *testing.T,
	typ layers.DHCPMsgType,
	clientIP, requestedIP, serverID netip.Addr,
	relayIP netip.Addr,
	hostname string,
) []byte {
	t.Helper()
	serverMAC, err := net.ParseMAC(frameServerMAC)
	require.NoError(t, err)
	clientIP = validIPv4OrUnspecified(clientIP)
	srcIP := clientIP
	srcPort := layers.UDPPort(68)
	dstPort := layers.UDPPort(67)
	if relayIP.IsValid() {
		srcIP = relayIP
		srcPort = 67
	}
	ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: srcIP.AsSlice(), DstIP: net.IPv4bcast}
	udp := &layers.UDP{SrcPort: srcPort, DstPort: dstPort}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	options := layers.DHCPOptions{layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(typ)})}
	if requestedIP.IsValid() {
		options = append(options, layers.NewDHCPOption(layers.DHCPOptRequestIP, requestedIP.AsSlice()))
	}
	if serverID.IsValid() {
		options = append(options, layers.NewDHCPOption(layers.DHCPOptServerID, serverID.AsSlice()))
	}
	if hostname != "" {
		options = append(options, layers.NewDHCPOption(layers.DHCPOptHostname, []byte(hostname)))
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpRequest, HardwareType: layers.LinkTypeEthernet,
		HardwareLen: uint8(len(frameClientMAC)), Xid: 0x10203040, Flags: 0x8000,
		ClientHWAddr: frameClientMAC, ClientIP: clientIP.AsSlice(), RelayAgentIP: validIPv4OrUnspecified(relayIP).AsSlice(), Options: options,
	}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: frameClientMAC, DstMAC: serverMAC, EthernetType: layers.EthernetTypeIPv4}, ip, udp, dhcp))
	return buf.Bytes()
}

func newDHCPFrame6(t *testing.T, typ layers.DHCPv6MsgType, ip netip.Addr, includeServerID bool) []byte {
	t.Helper()
	serverMAC, err := net.ParseMAC(frameServerMAC)
	require.NoError(t, err)
	clientDUID := (&layers.DHCPv6DUID{Type: layers.DHCPv6DUIDTypeLL, HardwareType: []byte{0, 1}, LinkLayerAddress: frameClientMAC}).Encode()
	options := layers.DHCPv6Options{layers.NewDHCPv6Option(layers.DHCPv6OptClientID, clientDUID)}
	if includeServerID {
		serverDUID := (&layers.DHCPv6DUID{Type: layers.DHCPv6DUIDTypeLL, HardwareType: []byte{0, 1}, LinkLayerAddress: serverMAC}).Encode()
		options = append(options, layers.NewDHCPv6Option(layers.DHCPv6OptServerID, serverDUID))
	}
	if ip.IsValid() {
		options = append(options, (dhcpsvc.IANAOption{ID: 1, T1: 12 * time.Hour, T2: 19 * time.Hour, Nested: []dhcpsvc.IAAddrOption{{Addr: ip, PreferredLifetime: 24 * time.Hour, ValidLifetime: 24 * time.Hour}}}).Encode())
	}
	ipLayer := &layers.IPv6{Version: 6, HopLimit: 64, NextHeader: layers.IPProtocolUDP, SrcIP: netip.IPv6Unspecified().AsSlice(), DstIP: netip.MustParseAddr("ff02::1:2").AsSlice()}
	udp := &layers.UDP{SrcPort: 546, DstPort: 547}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ipLayer))
	dhcp := &layers.DHCPv6{MsgType: typ, TransactionID: []byte{0x10, 0x20, 0x30}, Options: options}
	buf := gopacket.NewSerializeBuffer()
	require.NoError(t, gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true},
		&layers.Ethernet{SrcMAC: frameClientMAC, DstMAC: serverMAC, EthernetType: layers.EthernetTypeIPv6}, ipLayer, udp, dhcp))
	return buf.Bytes()
}

func remarshal6(t *testing.T, frame []byte, change func(*layers.DHCPv6)) []byte {
	t.Helper()
	pkt := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
	eth := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
	ip := pkt.Layer(layers.LayerTypeIPv6).(*layers.IPv6)
	udp := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
	dhcp, ok := pkt.Layer(layers.LayerTypeDHCPv6).(*layers.DHCPv6)
	require.True(t, ok)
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

func validIPv4OrUnspecified(ip netip.Addr) netip.Addr {
	if ip.IsValid() {
		return ip
	}
	return netip.IPv4Unspecified()
}

func decodeFrameResult(t *testing.T, res wireAnswer) (got frameResult) {
	t.Helper()
	require.NoError(t, json.Unmarshal(res.OK, &got))
	return got
}

func requireDHCPv4(t *testing.T, pkt gopacket.Packet) (dhcp *layers.DHCPv4) {
	t.Helper()
	var ok bool
	dhcp, ok = pkt.Layer(layers.LayerTypeDHCPv4).(*layers.DHCPv4)
	require.True(t, ok, "response must contain DHCPv4")
	return dhcp
}

func assertMessageType4(t *testing.T, frame []byte, typ layers.DHCPMsgType) {
	t.Helper()
	pkt := gopacket.NewPacket(frame, layers.LinkTypeEthernet, gopacket.Default)
	assert.Equal(t, typ, dhcpMessageType4(t, requireDHCPv4(t, pkt)))
}

func assertDHCPv4Option(t *testing.T, dhcp *layers.DHCPv4, code layers.DHCPOpt, data []byte) {
	t.Helper()
	for _, option := range dhcp.Options {
		if option.Type == code {
			assert.Equal(t, data, option.Data)
			return
		}
	}
	t.Errorf("DHCPv4 response is missing option %d", code)
}

func assertDHCPv6Option(t *testing.T, dhcp *layers.DHCPv6, code layers.DHCPv6Opt, data []byte) {
	t.Helper()
	for _, option := range dhcp.Options {
		if option.Code == code {
			assert.Equal(t, data, option.Data)
			return
		}
	}
	t.Errorf("DHCPv6 response is missing option %d", code)
}

func newRequestFrame4(t *testing.T) []byte {
	t.Helper()
	serverMAC, err := net.ParseMAC(frameServerMAC)
	require.NoError(t, err)
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    netip.IPv4Unspecified().AsSlice(),
		DstIP:    net.IPv4bcast,
	}
	udp := &layers.UDP{SrcPort: 68, DstPort: 67}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	dhcp := &layers.DHCPv4{
		Operation:    layers.DHCPOpRequest,
		HardwareType: layers.LinkTypeEthernet,
		HardwareLen:  uint8(len(frameClientMAC)),
		Xid:          0x01020304,
		Flags:        0x8000,
		ClientHWAddr: frameClientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeRequest)}),
			layers.NewDHCPOption(layers.DHCPOptRequestIP, netip.MustParseAddr("192.0.2.100").AsSlice()),
			layers.NewDHCPOption(layers.DHCPOptServerID, netip.MustParseAddr("192.0.2.2").AsSlice()),
		},
	}
	buf := gopacket.NewSerializeBuffer()
	err = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}, &layers.Ethernet{
		SrcMAC:       frameClientMAC,
		DstMAC:       serverMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}, ip, udp, dhcp)
	require.NoError(t, err)
	return buf.Bytes()
}

func newDiscoverFrame4(t *testing.T) []byte {
	return newDiscoverFrame4WithHardware(t, frameClientMAC, frameClientMAC, uint8(len(frameClientMAC)))
}

func newDiscoverFrame4WithHardware(
	t *testing.T,
	ethernetHWAddr net.HardwareAddr,
	clientHWAddr net.HardwareAddr,
	hardwareLen uint8,
) []byte {
	t.Helper()
	serverMAC, err := net.ParseMAC(frameServerMAC)
	require.NoError(t, err)
	ip := &layers.IPv4{
		Version:  4,
		TTL:      64,
		Protocol: layers.IPProtocolUDP,
		SrcIP:    netip.IPv4Unspecified().AsSlice(),
		DstIP:    net.IPv4bcast,
	}
	udp := &layers.UDP{SrcPort: 68, DstPort: 67}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	dhcp := &layers.DHCPv4{
		Operation:    layers.DHCPOpRequest,
		HardwareType: layers.LinkTypeEthernet,
		HardwareLen:  hardwareLen,
		Xid:          0x01020304,
		ClientHWAddr: clientHWAddr,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
		},
	}
	buf := gopacket.NewSerializeBuffer()
	err = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}, &layers.Ethernet{
		SrcMAC:       ethernetHWAddr,
		DstMAC:       serverMAC,
		EthernetType: layers.EthernetTypeIPv4,
	}, ip, udp, dhcp)
	require.NoError(t, err)
	return buf.Bytes()
}

func newSolicitFrame6(t *testing.T) []byte {
	t.Helper()
	serverMAC, err := net.ParseMAC(frameServerMAC)
	require.NoError(t, err)
	clientDUID := (&layers.DHCPv6DUID{
		Type:             layers.DHCPv6DUIDTypeLL,
		HardwareType:     []byte{0, 1},
		LinkLayerAddress: frameClientMAC,
	}).Encode()
	iana := (dhcpsvc.IANAOption{
		ID: 1,
		T1: 12 * time.Hour,
		T2: 19 * time.Hour,
		Nested: []dhcpsvc.IAAddrOption{{
			Addr:              netip.MustParseAddr("2001:db8::100"),
			PreferredLifetime: 24 * time.Hour,
			ValidLifetime:     24 * time.Hour,
		}},
	}).Encode()
	ip := &layers.IPv6{
		Version:    6,
		HopLimit:   64,
		NextHeader: layers.IPProtocolUDP,
		SrcIP:      netip.IPv6Unspecified().AsSlice(),
		DstIP:      net.ParseIP("ff02::1:2").To16(),
	}
	udp := &layers.UDP{SrcPort: 546, DstPort: 547}
	require.NoError(t, udp.SetNetworkLayerForChecksum(ip))
	dhcp := &layers.DHCPv6{
		MsgType:       layers.DHCPv6MsgTypeSolicit,
		TransactionID: []byte{1, 2, 3},
		Options: layers.DHCPv6Options{
			layers.NewDHCPv6Option(layers.DHCPv6OptClientID, clientDUID),
			iana,
			layers.NewDHCPv6Option(layers.DHCPv6OptRapidCommit, nil),
		},
	}
	buf := gopacket.NewSerializeBuffer()
	err = gopacket.SerializeLayers(buf, gopacket.SerializeOptions{
		FixLengths:       true,
		ComputeChecksums: true,
	}, &layers.Ethernet{
		SrcMAC:       frameClientMAC,
		DstMAC:       serverMAC,
		EthernetType: layers.EthernetTypeIPv6,
	}, ip, udp, dhcp)
	require.NoError(t, err)
	return buf.Bytes()
}

func dhcpMessageType4(t *testing.T, dhcp *layers.DHCPv4) layers.DHCPMsgType {
	t.Helper()
	for _, option := range dhcp.Options {
		if option.Type == layers.DHCPOptMessageType && len(option.Data) == 1 {
			return layers.DHCPMsgType(option.Data[0])
		}
	}
	t.Fatalf("DHCPv4 message has no message-type option")
	return 0
}
