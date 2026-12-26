package main

import (
	"errors"
	"net"
	"net/netip"
	"slices"
	"strings"

	"github.com/AdguardTeam/golibs/netutil"
	"golang.org/x/net/idna"
)

// show returns the text of the value or of the error.
func show[T any](v T, err error) (s any) {
	if err != nil {
		return err
	}

	return v
}

func init() {
	register(map[string]func(a args) (res string, err error){
		"to_ascii": func(a args) (string, error) {
			s, err := idna.ToASCII(a.str(0))

			return s + "|" + join(err), nil
		},
		"to_unicode": func(a args) (string, error) {
			s, err := idna.ToUnicode(a.str(0))

			return s + "|" + join(err), nil
		},
		"net_split_host_port": func(a args) (string, error) {
			host, port, err := net.SplitHostPort(a.str(0))
			if err != nil {
				return "", err
			}

			return join(host, port, net.JoinHostPort(host, port)), nil
		},
		"split_host_port": func(a args) (string, error) {
			host, port, err := netutil.SplitHostPort(a.str(0))
			if err != nil {
				return "", err
			}

			return join(host, port, netutil.JoinHostPort(host, port)), nil
		},
		"split_host": func(a args) (string, error) {
			host, err := netutil.SplitHost(a.str(0))
			if err != nil {
				return "", err
			}

			return join(host, netutil.JoinHostPort(host, 1)), nil
		},
		"host_port": func(a args) (string, error) {
			hp, err := netutil.ParseHostPort(a.str(0))
			if err != nil {
				return "", err
			}

			return join(hp, hp.Host, hp.Port), nil
		},
		"name": func(a args) (string, error) {
			s := a.str(0)

			return join(
				netutil.ValidateDomainName(s),
				netutil.ValidateHostname(s),
				netutil.IsValidHostname(s),
				netutil.ValidateHostnameLabel(s),
				netutil.IsValidHostnameLabel(s),
			), nil
		},
		"subdomains": func(a args) (string, error) {
			domain, top := a.str(0), a.str(1)

			return join(
				netutil.IsSubdomain(domain, top),
				netutil.IsImmediateSubdomain(domain, top),
				strings.Join(netutil.Subdomains(domain), ","),
			), nil
		},
		"ip_text": func(a args) (string, error) {
			s := a.str(0)
			_, err := netutil.ParseIP(s)

			return join(
				net.ParseIP(s),
				err,
				show(netutil.ParseIPv4(s)),
				netutil.IsValidIPString(s),
				netutil.IsValidIPPortString(s),
				netutil.IsValidIPPrefixString(s),
			), nil
		},
		"netutil_prefix": func(a args) (string, error) {
			p := netutil.Prefix{}
			err := p.UnmarshalText(a[0])

			return join(p), err
		},
		"ip_to_addr": func(a args) (string, error) {
			ip := net.IP(a[0])
			if len(ip) == 0 {
				ip = nil
			}

			return join(
				show(netutil.IPToAddr(ip, netutil.AddrFamilyIPv4)),
				show(netutil.IPToAddr(ip, netutil.AddrFamilyIPv6)),
				show(netutil.IPToAddrNoMapped(ip)),
				ip,
			), nil
		},
		"reversed": func(a args) (string, error) {
			s := a.str(0)

			return join(
				show(netutil.IPFromReversedAddr(s)),
				show(netutil.PrefixFromReversedAddr(s)),
				show(netutil.ExtractReversedAddr(s)),
			), nil
		},
		"ip_to_reversed": func(a args) (string, error) {
			return netutil.IPToReversedAddr(netip.MustParseAddr(a.str(0)).AsSlice())
		},
		"networks": func(a args) (string, error) {
			ip := netip.MustParseAddr(a.str(0))

			return join(netutil.IsLocallyServed(ip), netutil.IsSpecialPurpose(ip)), nil
		},
		"prefer": func(a args) (string, error) {
			var x, y netip.Addr
			// Empty text is the invalid address.
			if err := errors.Join(x.UnmarshalText(a[0]), y.UnmarshalText(a[1])); err != nil {
				return "", err
			}

			return join(netutil.PreferIPv4(x, y), netutil.PreferIPv6(x, y)), nil
		},
		"sort_prefer": func(a args) (string, error) {
			addrs := make([]netip.Addr, len(a))
			for i := range a {
				// Empty text is the invalid address.
				if err := addrs[i].UnmarshalText(a[i]); err != nil {
					return "", err
				}
			}

			v6 := slices.Clone(addrs)
			slices.SortFunc(addrs, netutil.PreferIPv4)
			slices.SortFunc(v6, netutil.PreferIPv6)

			return join(addrs, v6), nil
		},
		"mac": func(a args) (string, error) {
			s := a.str(0)

			return join(show(net.ParseMAC(s)), netutil.IsValidMACString(s)), nil
		},
		"validate_mac": func(a args) (string, error) {
			mac := net.HardwareAddr(a[0])

			return join(mac, netutil.ValidateMAC(mac)), nil
		},
		"addr_family": func(a args) (string, error) {
			return join(netutil.AddrFamilyFromRRType(uint16(a.uint(0)))), nil
		},
	})
}
