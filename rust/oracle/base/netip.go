package main

import (
	"net/netip"
)

// describe returns everything that the port can tell about an address.
func describe(ip netip.Addr) (s string) {
	return join(
		ip,
		ip.StringExpanded(),
		string(must(ip.MarshalText())),
		ip.IsValid(), ip.Is4(), ip.Is6(), ip.Is4In6(),
		ip.IsLinkLocalUnicast(), ip.IsLoopback(), ip.IsMulticast(),
		ip.IsInterfaceLocalMulticast(), ip.IsLinkLocalMulticast(),
		ip.IsGlobalUnicast(), ip.IsPrivate(), ip.IsUnspecified(),
		ip.BitLen(),
		ip.Zone(),
		ip.Unmap(), ip.Next(), ip.Prev(), ip.WithZone(""), ip.WithZone("a long name of a zone"),
		ip.AsSlice(), ip.As16(),
	)
}

func init() {
	register(map[string]func(a args) (res string, err error){
		"addr": func(a args) (string, error) {
			ip, err := netip.ParseAddr(a.str(0))
			if err != nil {
				return "", err
			}

			return describe(ip), nil
		},
		"addr_text": func(a args) (string, error) {
			var ip netip.Addr
			err := ip.UnmarshalText(a[0])

			return string(must(ip.MarshalText())), err
		},
		"addr_cmp": func(a args) (string, error) {
			x, y := netip.MustParseAddr(a.str(0)), netip.MustParseAddr(a.str(1))

			return join(x.Compare(y), x == y), nil
		},
		"addr_prefix": func(a args) (string, error) {
			ip := netip.MustParseAddr(a.str(0))
			from := netip.PrefixFrom(ip, a.int(1))
			p, err := ip.Prefix(a.int(1))

			return join(p, from, from.Bits(), string(must(from.MarshalText()))), err
		},
		"addr_port": func(a args) (string, error) {
			ap, err := netip.ParseAddrPort(a.str(0))

			return join(ap, ap.Addr(), ap.Port(), string(must(ap.MarshalText()))), err
		},
		"addr_port_cmp": func(a args) (string, error) {
			x, y := netip.MustParseAddrPort(a.str(0)), netip.MustParseAddrPort(a.str(1))

			return join(x.Compare(y), x == y), nil
		},
		"prefix": func(a args) (string, error) {
			p, err := netip.ParsePrefix(a.str(0))

			return join(p, p.Addr(), p.Bits(), p.Masked(), p.IsSingleIP(), string(must(p.MarshalText()))), err
		},
		"prefix_ops": func(a args) (string, error) {
			p, q := netip.MustParsePrefix(a.str(0)), netip.MustParsePrefix(a.str(1))
			ip := netip.MustParseAddr(a.str(2))

			return join(p.Compare(q), p == q, p.Overlaps(q), p.Contains(ip), q.Contains(ip)), nil
		},
	})
}
