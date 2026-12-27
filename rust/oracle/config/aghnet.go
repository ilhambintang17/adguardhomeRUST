package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/netip"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/golibs/osutil"
)

type localNetIface struct {
	addrs      []net.Addr
	err        error
	emptyReads int
}

func (iface *localNetIface) Addrs() ([]net.Addr, error) {
	if iface.err != nil {
		return nil, iface.err
	}
	if iface.emptyReads > 0 {
		iface.emptyReads--
		return nil, nil
	}

	return iface.addrs, nil
}

func runAghnetLocalCases() (any, error) {
	gateway := func(stdout string, code osutil.ExitCode, cmdErr error) string {
		cmd := agh.NewCommandConstructor("ip route show dev ifaceName", code, stdout, cmdErr)
		return aghnet.GatewayIP(context.Background(), discardLogger, cmd, "ifaceName").String()
	}

	gateways := map[string]string{
		"success_v4": gateway("default via 1.2.3.4 onlink", 0, nil),
		"success_v6": gateway("default via ::ffff onlink", 0, nil),
		"bad_output": gateway("non-default via 1.2.3.4 onlink", 0, nil),
		"err_runcmd": gateway("", 0, errors.New("can't run command")),
		"bad_code":   gateway("", 1, nil),
	}

	broadcasts := []string{}
	for _, text := range []string{
		"192.168.0.1/0",
		"192.168.0.1/20",
		"102:304:506:708:90a:b0c:d0e:f10/128",
		"192.168.0.1/32",
		"0.0.0.0/0",
		"",
	} {
		var pref netip.Prefix
		if text != "" {
			var err error
			pref, err = netip.ParsePrefix(text)
			if err != nil {
				return nil, err
			}
		}
		broadcasts = append(broadcasts, aghnet.BroadcastFromPref(pref).String())
	}

	checkPort := func(network string, addr netip.AddrPort) string {
		err := aghnet.CheckPort(network, addr)
		if err == nil {
			return ""
		}
		var opErr *net.OpError
		if errors.As(err, &opErr) {
			return opErr.Op
		}

		return err.Error()
	}
	tcp, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = tcp.Close() }()
	tcpAddr, ok := tcp.Addr().(*net.TCPAddr)
	if !ok {
		return nil, errors.New("unexpected TCP listener address type")
	}
	udp, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = udp.Close() }()
	udpAddr, ok := udp.LocalAddr().(*net.UDPAddr)
	if !ok {
		return nil, errors.New("unexpected UDP listener address type")
	}
	ports := map[string]string{
		"tcp_bound":   checkPort("tcp", tcpAddr.AddrPort()),
		"udp_bound":   checkPort("udp", udpAddr.AddrPort()),
		"bad_network": checkPort("bad_network", netip.AddrPort{}),
		"can_bind":    checkPort("udp", netip.AddrPortFrom(netip.IPv4Unspecified(), 0)),
	}

	ips := []net.IP{
		{127, 0, 0, 1},
		{192, 168, 0, 1},
		{8, 8, 8, 8},
	}
	noMut := aghnet.NewIPMut(nil)
	noMutated := make([]string, len(ips))
	for i, ip := range ips {
		noMut.Load()(ip)
		noMutated[i] = ip.String()
	}
	zeroMut := aghnet.NewIPMut(func(ip net.IP) {
		for i := range ip {
			ip[i] = 0
		}
	})
	zeroed := make([]string, len(ips))
	for i, ip := range ips {
		clone := append(net.IP(nil), ip...)
		zeroMut.Load()(clone)
		zeroed[i] = clone.String()
	}

	validHosts := []string{}
	for _, text := range []string{"127.0.0.1", "fe00::1", "::ffff:1.2.3.4"} {
		ip, err := netip.ParseAddr(text)
		if err != nil {
			return nil, err
		}
		validHosts = append(validHosts, aghnet.GenerateHostname(ip))
	}
	invalidHostnamePanics := false
	func() {
		defer func() { invalidHostnamePanics = recover() != nil }()
		_ = aghnet.GenerateHostname(netip.Addr{})
	}()

	comments := []bool{
		aghnet.IsCommentOrEmpty(""),
		aghnet.IsCommentOrEmpty("# comment"),
		aghnet.IsCommentOrEmpty("1.2.3.4"),
	}

	ipv4 := net.IP{1, 2, 3, 4}
	ipv6 := net.IP{1, 2, 3, 4, 5, 6, 7, 8, 9, 0, 1, 2, 3, 4, 5, 6}
	addr4 := &net.IPNet{IP: ipv4}
	addr6 := &net.IPNet{IP: ipv6}
	interfaceCases := map[string]struct {
		iface localNetIface
		ipv   aghnet.IPVersion
	}{
		"ipv4_success":           {localNetIface{addrs: []net.Addr{addr4}}, aghnet.IPVersion4},
		"ipv4_success_with_ipv6": {localNetIface{addrs: []net.Addr{addr6, addr4}}, aghnet.IPVersion4},
		"ipv4_error":             {localNetIface{err: errors.New("test error")}, aghnet.IPVersion4},
		"ipv6_success":           {localNetIface{addrs: []net.Addr{addr6}}, aghnet.IPVersion6},
		"ipv6_success_with_ipv4": {localNetIface{addrs: []net.Addr{addr6, addr4}}, aghnet.IPVersion6},
		"ipv6_error":             {localNetIface{err: errors.New("test error")}, aghnet.IPVersion6},
		"bad_proto":              {localNetIface{}, aghnet.IPVersion4 + aghnet.IPVersion6},
		"ipaddr_v4":              {localNetIface{addrs: []net.Addr{&net.IPAddr{IP: ipv4}}}, aghnet.IPVersion4},
		"ipaddr_v6":              {localNetIface{addrs: []net.Addr{&net.IPAddr{IP: ipv6}}}, aghnet.IPVersion6},
		"non_ipv4":               {localNetIface{addrs: []net.Addr{&net.UnixAddr{}}}, aghnet.IPVersion4},
	}
	ipAddrs := map[string]any{}
	for name, tc := range interfaceCases {
		addrs, err := aghnet.IfaceIPAddrs(&tc.iface, tc.ipv)
		ipAddrs[name] = netIPResult(addrs, err)
	}

	dnsCases := map[string]struct {
		iface localNetIface
		ipv   aghnet.IPVersion
	}{
		"ipv4_success":           {localNetIface{addrs: []net.Addr{addr4}}, aghnet.IPVersion4},
		"ipv4_success_with_ipv6": {localNetIface{addrs: []net.Addr{addr6, addr4}}, aghnet.IPVersion4},
		"ipv4_error":             {localNetIface{err: errors.New("test error")}, aghnet.IPVersion4},
		"ipv4_wait":              {localNetIface{addrs: []net.Addr{addr4}, emptyReads: 1}, aghnet.IPVersion4},
		"ipv6_success":           {localNetIface{addrs: []net.Addr{addr6}}, aghnet.IPVersion6},
		"ipv6_success_with_ipv4": {localNetIface{addrs: []net.Addr{addr6, addr4}}, aghnet.IPVersion6},
		"ipv6_error":             {localNetIface{err: errors.New("test error")}, aghnet.IPVersion6},
		"ipv6_wait":              {localNetIface{addrs: []net.Addr{addr6}, emptyReads: 1}, aghnet.IPVersion6},
		"empty":                  {localNetIface{}, aghnet.IPVersion4},
		"many":                   {localNetIface{addrs: []net.Addr{addr4, addr4}}, aghnet.IPVersion4},
	}
	dnsAddrs := map[string]any{}
	for name, tc := range dnsCases {
		addrs, err := aghnet.IfaceDNSIPAddrs(context.Background(), discardLogger, &tc.iface, tc.ipv, 2, 0)
		dnsAddrs[name] = netIPResult(addrs, err)
	}

	ifaceJSON := &aghnet.NetInterface{
		Addresses:    []netip.Addr{netip.MustParseAddr("1.2.3.4"), netip.MustParseAddr("aaaa::1")},
		Subnets:      []netip.Prefix{netip.MustParsePrefix("1.2.3.4/24"), netip.MustParsePrefix("aaaa::1/8")},
		Name:         "iface0",
		HardwareAddr: net.HardwareAddr{0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff},
		Flags:        net.FlagUp | net.FlagMulticast,
		MTU:          1500,
	}
	var ifaceJSONBuf bytes.Buffer
	if err := json.NewEncoder(&ifaceJSONBuf).Encode(ifaceJSON); err != nil {
		return nil, err
	}

	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = listener.Close() }()
	secondListener, inUseErr := net.Listen("tcp", listener.Addr().String())
	if inUseErr == nil {
		_ = secondListener.Close()
		return nil, errors.New("second TCP listener unexpectedly bound")
	}

	return map[string]any{
		"broadcast":  broadcasts,
		"check_port": ports,
		"gateway":    gateways,
		"hostname": map[string]any{
			"invalid_panics": invalidHostnamePanics,
			"valid":          validHosts,
		},
		"ip_mut": map[string]any{
			"no_mutation":   noMutated,
			"zero_mutation": zeroed,
		},
		"iface_ip_addrs":     ipAddrs,
		"iface_dns_ip_addrs": dnsAddrs,
		"net_interface_json": ifaceJSONBuf.String(),
		"is_addr_in_use": map[string]bool{
			"addr_in_use": aghnet.IsAddrInUse(inUseErr),
			"another":     aghnet.IsAddrInUse(errors.New("not addr in use")),
		},
		"is_comment_or_empty": comments,
	}, nil
}

func netIPResult(ips []net.IP, err error) map[string]any {
	result := map[string]any{"error": "", "ips": []string(nil)}
	if err != nil {
		result["error"] = err.Error()
	}
	if ips != nil {
		addresses := make([]string, 0, len(ips))
		for _, ip := range ips {
			addresses = append(addresses, ip.String())
		}
		result["ips"] = addresses
	}

	return result
}
