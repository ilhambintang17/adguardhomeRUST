// Package dhcpd has copies of the unexported JSON types of the package with the
// same name, since their names are a part of the error messages.
package dhcpd

import (
	"net/netip"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
)

type v4ServerConfJSON struct {
	GatewayIP     netip.Addr `json:"gateway_ip"`
	RangeStart    netip.Addr `json:"range_start"`
	RangeEnd      netip.Addr `json:"range_end"`
	SubnetMask    netip.Addr `json:"subnet_mask"`
	LeaseDuration uint32     `json:"lease_duration"`
}

type v6ServerConfJSON struct {
	RangeStart    netip.Addr `json:"range_start"`
	LeaseDuration uint32     `json:"lease_duration"`
}

type dhcpServerConfigJSON struct {
	V4            *v4ServerConfJSON `json:"v4"`
	V6            *v6ServerConfJSON `json:"v6"`
	InterfaceName string            `json:"interface_name"`
	Enabled       aghalg.NullBool   `json:"enabled"`
}

type leaseStatic struct {
	HWAddr   string     `json:"mac"`
	IP       netip.Addr `json:"ip"`
	Hostname string     `json:"hostname"`
}

type findActiveServerReq struct {
	Interface string `json:"interface"`
}

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"dhcpServerConfigJSON": func() any { return &dhcpServerConfigJSON{} },
		"leaseStatic":          func() any { return &leaseStatic{} },
		"findActiveServerReq":  func() any { return &findActiveServerReq{} },
	}
}
