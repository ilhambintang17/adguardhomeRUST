package main

import (
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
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
	require.Len(t, got.Leases, 1)
	require.Equal(t, netip.MustParseAddr("2001:db8::100"), got.Leases[0].IP)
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
		ClientHWAddr: frameClientMAC,
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeDiscover)}),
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
