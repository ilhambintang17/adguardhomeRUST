package main

import (
	"testing"

	"github.com/gopacket/gopacket/layers"
	"github.com/stretchr/testify/require"
)

func TestIPv4ConfigValidationOracle(t *testing.T) {
	base := func() *frameValidationConfig {
		return &frameValidationConfig{
			Enabled: true, Clock: true,
			GatewayIP: "192.0.2.1", SubnetMask: "255.255.255.0",
			RangeStart: "192.0.2.100", RangeEnd: "192.0.2.200",
			LeaseDurationSeconds: 86400, ReadTimeoutMilliseconds: 100,
		}
	}
	zero := uint8(0)
	three := uint8(3)

	testCases := []struct {
		name  string
		input *frameValidationConfig
		want  string
	}{
		{name: "nil", input: nil, want: "no value"},
		{name: "disabled", input: &frameValidationConfig{}, want: ""},
		{name: "valid", input: base(), want: ""},
		{name: "no_clock", input: func() *frameValidationConfig { c := base(); c.Clock = false; return c }(), want: "Clock: no value"},
		{name: "bad_lease_duration", input: func() *frameValidationConfig { c := base(); c.LeaseDurationSeconds = 0; return c }(), want: "LeaseDuration: not positive: 0s"},
		{name: "bad_read_timeout", input: func() *frameValidationConfig { c := base(); c.ReadTimeoutMilliseconds = 0; return c }(), want: "ReadTimeout: not positive: 0s"},
		{name: "bad_gateway_ip", input: func() *frameValidationConfig { c := base(); c.GatewayIP = "2001:db8::100"; return c }(), want: "gateway ip: 2001:db8::100: must be a valid ipv4\nrange start 192.0.2.100 is not within 2001:db8::100/24"},
		{name: "bad_subnet_mask", input: func() *frameValidationConfig { c := base(); c.SubnetMask = "2001:db8::100"; return c }(), want: "subnet mask: 2001:db8::100: must be a valid ipv4 cidr mask"},
		{name: "bad_range_start", input: func() *frameValidationConfig { c := base(); c.RangeStart = "2001:db8::100"; return c }(), want: "range start: 2001:db8::100: must be a valid ipv4\nrange start 2001:db8::100 is not within 192.0.2.1/24\ninvalid ip range: 2001:db8::100 and 192.0.2.200 must be within the same address family"},
		{name: "bad_range_end", input: func() *frameValidationConfig { c := base(); c.RangeEnd = "2001:db8::100"; return c }(), want: "range end: 2001:db8::100: must be a valid ipv4\nrange end 2001:db8::100 is not within 192.0.2.1/24\ninvalid ip range: 192.0.2.100 and 2001:db8::100 must be within the same address family"},
		{name: "bad_mask_continuity", input: func() *frameValidationConfig { c := base(); c.SubnetMask = "255.0.255.0"; return c }(), want: "subnet mask: 255.0.255.0: must be a valid ipv4 cidr mask"},
		{name: "zero_mask", input: func() *frameValidationConfig { c := base(); c.SubnetMask = "0.0.0.0"; return c }(), want: ""},
		{name: "bad_option_length", input: func() *frameValidationConfig {
			c := base()
			c.Options4 = []frameV4Option{{Code: layers.DHCPOptHostname, Data: []byte{1}, Length: &three}}
			return c
		}(), want: "options: at index: 0: length: not equal to expected value: got 3, want 1"},
		{name: "bad_option_code", input: func() *frameValidationConfig {
			c := base()
			c.Options4 = []frameV4Option{{Code: layers.DHCPOptPad, Data: []byte{}, Length: &zero}}
			return c
		}(), want: "options: at index: 0: code: out of range: must be no less than 1, got 0"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "validate_v4", Validation: tc.input})
			require.Equal(t, tc.want, res.Err)
		})
	}
}

func TestIPv6ConfigValidationOracle(t *testing.T) {
	base := func() *frameValidationConfig {
		return &frameValidationConfig{
			Enabled: true, Clock: true,
			RangeStart: "2001:db8::100", RangeEnd: "2001:db8::1ff", SubnetPrefix: "2001:db8::/64",
			LeaseDurationSeconds: 86400, ReadTimeoutMilliseconds: 100,
		}
	}
	three := uint16(3)

	testCases := []struct {
		name  string
		input *frameValidationConfig
		want  string
	}{
		{name: "nil", input: nil, want: "no value"},
		{name: "disabled", input: &frameValidationConfig{}, want: ""},
		{name: "valid", input: base(), want: ""},
		{name: "no_clock", input: func() *frameValidationConfig { c := base(); c.Clock = false; return c }(), want: "Clock: no value"},
		{name: "bad_range_start_family", input: func() *frameValidationConfig { c := base(); c.RangeStart = "192.0.2.1"; return c }(), want: "range start: 192.0.2.1: must be a valid ipv6"},
		{name: "bad_lease_duration", input: func() *frameValidationConfig { c := base(); c.LeaseDurationSeconds = 0; return c }(), want: "LeaseDuration: not positive: 0s"},
		{name: "bad_read_timeout", input: func() *frameValidationConfig { c := base(); c.ReadTimeoutMilliseconds = 0; return c }(), want: "ReadTimeout: not positive: 0s"},
		{name: "bad_range_end", input: func() *frameValidationConfig { c := base(); c.RangeEnd = "2001:db8::1"; return c }(), want: "range end: 2001:db8::1: must be greater than range start 2001:db8::100"},
		{name: "bad_range_end_family", input: func() *frameValidationConfig { c := base(); c.RangeEnd = "192.0.2.1"; return c }(), want: "range end: 192.0.2.1: must be a valid ipv6"},
		{name: "zero_range_end", input: func() *frameValidationConfig { c := base(); c.RangeEnd = ""; return c }(), want: "range end: invalid IP: must be a valid ipv6"},
		{name: "zero_subnet_prefix", input: func() *frameValidationConfig { c := base(); c.SubnetPrefix = ""; return c }(), want: "subnet prefix: invalid Prefix: must be a valid ipv6 prefix"},
		{name: "bad_prefix", input: func() *frameValidationConfig { c := base(); c.SubnetPrefix = "2001:db9::/64"; return c }(), want: "range start 2001:db8::100 is not within 2001:db9::/64"},
		{name: "bad_prefix_family", input: func() *frameValidationConfig { c := base(); c.SubnetPrefix = "192.0.2.0/24"; return c }(), want: "subnet prefix: 192.0.2.0/24: must be a valid ipv6 prefix"},
		{name: "bad_option_length", input: func() *frameValidationConfig {
			c := base()
			c.Options6 = []frameV6Option{{Code: layers.DHCPv6OptClientID, Data: []byte{1}, Length: &three}}
			return c
		}(), want: "options: at index: 0: length: not equal to expected value: got 3, want 1"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "validate_v6", Validation: tc.input})
			require.Equal(t, tc.want, res.Err)
		})
	}
}

func TestDHCPServiceConfigValidationOracle(t *testing.T) {
	validV4 := func() *frameValidationConfig {
		return &frameValidationConfig{
			Enabled: true, Clock: true,
			GatewayIP: "192.0.2.1", SubnetMask: "255.255.255.0",
			RangeStart: "192.0.2.100", RangeEnd: "192.0.2.200",
			LeaseDurationSeconds: 86400, ReadTimeoutMilliseconds: 100,
		}
	}
	validV6 := func() *frameValidationConfig {
		return &frameValidationConfig{Enabled: false}
	}
	validEnabledV6 := func() *frameValidationConfig {
		return &frameValidationConfig{
			Enabled: true, Clock: true,
			RangeStart: "2001:db8::100", RangeEnd: "2001:db8::1ff", SubnetPrefix: "2001:db8::/64",
			LeaseDurationSeconds: 86400, ReadTimeoutMilliseconds: 100,
		}
	}
	valid := func() *frameValidationConfig {
		return &frameValidationConfig{
			Enabled: true, LocalDomainName: "local",
			Interfaces: []frameValidateIface{{Name: "oracle0", V4: validV4(), V6: validV6()}},
		}
	}

	testCases := []struct {
		name  string
		input *frameValidationConfig
		want  string
	}{
		{name: "nil", input: nil, want: "no value"},
		{name: "disabled", input: &frameValidationConfig{Enabled: false}, want: ""},
		{name: "valid", input: valid(), want: ""},
		{name: "v6_only", input: func() *frameValidationConfig {
			c := valid()
			c.Interfaces[0].V4.Enabled = false
			c.Interfaces[0].V6 = validEnabledV6()
			return c
		}(), want: ""},
		{name: "no_database", input: func() *frameValidationConfig { c := valid(); c.Missing = []string{"database"}; return c }(), want: "conf.Database: no value"},
		{name: "no_address_checker", input: func() *frameValidationConfig { c := valid(); c.Missing = []string{"address_checker"}; return c }(), want: "conf.AddressChecker: no value"},
		{name: "no_logger", input: func() *frameValidationConfig { c := valid(); c.Missing = []string{"logger"}; return c }(), want: "conf.Logger: no value"},
		{name: "no_network_manager", input: func() *frameValidationConfig { c := valid(); c.Missing = []string{"network_device_manager"}; return c }(), want: "conf.NetworkDeviceManager: no value"},
		{name: "invalid_domain", input: func() *frameValidationConfig { c := valid(); c.LocalDomainName = "bad..domain"; return c }(), want: "conf.LocalDomainName:"},
		{name: "no_interfaces", input: func() *frameValidationConfig { c := valid(); c.Interfaces = nil; return c }(), want: "conf.Interfaces: empty value"},
		{name: "empty_name", input: func() *frameValidationConfig { c := valid(); c.Interfaces[0].Name = ""; return c }(), want: "conf.Interfaces: \"\": empty value\nconf.Interfaces: no enabled interfaces"},
		{name: "nil_interface_fields", input: func() *frameValidationConfig {
			c := valid()
			c.Interfaces[0].V4 = nil
			c.Interfaces[0].V6 = nil
			c.Interfaces[0].Present = true
			return c
		}(), want: "conf.Interfaces: \"oracle0\": ipv4: no value\nipv6: no value\nconf.Interfaces: no enabled interfaces"},
		{name: "nil_interface_pointer", input: func() *frameValidationConfig {
			c := valid()
			c.Interfaces[0].V4 = nil
			c.Interfaces[0].V6 = nil
			return c
		}(), want: "conf.Interfaces: \"oracle0\": no value\nconf.Interfaces: no enabled interfaces"},
		{name: "nil_ipv4", input: func() *frameValidationConfig { c := valid(); c.Interfaces[0].V4 = nil; return c }(), want: "conf.Interfaces: \"oracle0\": ipv4: no value\nconf.Interfaces: no enabled interfaces"},
		{name: "nil_ipv6", input: func() *frameValidationConfig {
			c := valid()
			c.Interfaces[0].V4.Enabled = false
			c.Interfaces[0].V6 = nil
			return c
		}(), want: "conf.Interfaces: \"oracle0\": ipv6: no value\nconf.Interfaces: no enabled interfaces"},
		{name: "all_interfaces_disabled", input: func() *frameValidationConfig { c := valid(); c.Interfaces[0].V4.Enabled = false; return c }(), want: "conf.Interfaces: no enabled interfaces"},
		{name: "overlapping_v4", input: func() *frameValidationConfig {
			c := valid()
			second := validV4()
			second.RangeStart = "192.0.2.150"
			c.Interfaces = append(c.Interfaces, frameValidateIface{Name: "oracle1", V4: second, V6: validV6()})
			return c
		}(), want: "conf.Interfaces: \"oracle1\": ipv4 range overlaps with \"oracle0\""},
		{name: "overlapping_v6", input: func() *frameValidationConfig {
			c := valid()
			first := &frameValidationConfig{Enabled: false}
			v6a := &frameValidationConfig{Enabled: true, Clock: true, RangeStart: "2001:db8::100", RangeEnd: "2001:db8::1ff", SubnetPrefix: "2001:db8::/64", LeaseDurationSeconds: 86400, ReadTimeoutMilliseconds: 100}
			v6b := &frameValidationConfig{Enabled: true, Clock: true, RangeStart: "2001:db8::180", RangeEnd: "2001:db8::2ff", SubnetPrefix: "2001:db8::/64", LeaseDurationSeconds: 86400, ReadTimeoutMilliseconds: 100}
			c.Interfaces[0].V4 = first
			c.Interfaces[0].V6 = v6a
			c.Interfaces = append(c.Interfaces, frameValidateIface{Name: "oracle1", V4: &frameValidationConfig{Enabled: false}, V6: v6b})
			return c
		}(), want: "conf.Interfaces: \"oracle1\": ipv6 range overlaps with \"oracle0\""},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "validate_service", Validation: tc.input})
			if tc.name == "invalid_domain" {
				require.Contains(t, res.Err, tc.want)
				return
			}
			require.Equal(t, tc.want, res.Err)
		})
	}
}

func TestLegacyDHCPv4ConfigValidationOracle(t *testing.T) {
	base := func() *frameValidationConfig {
		return &frameValidationConfig{
			GatewayIP: "192.168.10.1", SubnetMask: "255.255.255.0",
			RangeStart: "192.168.10.20", RangeEnd: "192.168.10.200",
		}
	}
	testCases := []struct {
		name  string
		input *frameValidationConfig
		want  string
	}{
		{name: "nil", input: nil, want: "dhcpv4: nil config"},
		{name: "gateway_in_range", input: func() *frameValidationConfig { c := base(); c.GatewayIP = "192.168.10.120"; return c }(), want: "dhcpv4: gateway ip 192.168.10.120 in the ip range: 192.168.10.20-192.168.10.200"},
		{name: "outside_range_start", input: func() *frameValidationConfig { c := base(); c.SubnetMask = "255.255.255.240"; return c }(), want: "dhcpv4: range start 192.168.10.20 is outside network 192.168.10.1/28"},
		{name: "outside_range_end", input: func() *frameValidationConfig { c := base(); c.SubnetMask = "255.255.255.224"; return c }(), want: "dhcpv4: range end 192.168.10.200 is outside network 192.168.10.1/27"},
	}
	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "validate_legacy_v4", Validation: tc.input})
			require.Equal(t, tc.want, res.Err)
		})
	}
}
