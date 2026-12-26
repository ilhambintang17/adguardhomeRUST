// Package dnsforward has copies of the unexported JSON types of the package with the
// same name, since their names are a part of the error messages.
package dnsforward

import (
	"net/netip"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
)

type jsonUpstreamMode string

type jsonDNSConfig struct {
	Upstreams                *[]string               `json:"upstream_dns"`
	UpstreamsFile            *string                 `json:"upstream_dns_file"`
	Bootstraps               *[]string               `json:"bootstrap_dns"`
	Fallbacks                *[]string               `json:"fallback_dns"`
	ProtectionEnabled        *bool                   `json:"protection_enabled"`
	Ratelimit                *uint32                 `json:"ratelimit"`
	RatelimitSubnetLenIPv4   *uint                   `json:"ratelimit_subnet_len_ipv4"`
	RatelimitSubnetLenIPv6   *uint                   `json:"ratelimit_subnet_len_ipv6"`
	UpstreamTimeout          *int                    `json:"upstream_timeout"`
	RatelimitWhitelist       *[]netip.Addr           `json:"ratelimit_whitelist"`
	BlockingMode             *filtering.BlockingMode `json:"blocking_mode"`
	EDNSCSEnabled            *bool                   `json:"edns_cs_enabled"`
	EDNSCSUseCustom          *bool                   `json:"edns_cs_use_custom"`
	DNSSECEnabled            *bool                   `json:"dnssec_enabled"`
	DisableIPv6              *bool                   `json:"disable_ipv6"`
	UpstreamMode             *jsonUpstreamMode       `json:"upstream_mode"`
	BlockedResponseTTL       *uint32                 `json:"blocked_response_ttl"`
	CacheSize                *uint32                 `json:"cache_size"`
	CacheMinTTL              *uint32                 `json:"cache_ttl_min"`
	CacheMaxTTL              *uint32                 `json:"cache_ttl_max"`
	CacheEnabled             *bool                   `json:"cache_enabled"`
	CacheOptimistic          *bool                   `json:"cache_optimistic"`
	ResolveClients           *bool                   `json:"resolve_clients"`
	UsePrivateRDNS           *bool                   `json:"use_private_ptr_resolvers"`
	LocalPTRUpstreams        *[]string               `json:"local_ptr_upstreams"`
	BlockingIPv4             netip.Addr              `json:"blocking_ipv4"`
	BlockingIPv6             netip.Addr              `json:"blocking_ipv6"`
	DisabledUntil            *time.Time              `json:"protection_disabled_until"`
	EDNSCSCustomIP           netip.Addr              `json:"edns_cs_custom_ip"`
	DefaultLocalPTRUpstreams []string                `json:"default_local_ptr_upstreams,omitempty"`
}

type upstreamJSON struct {
	Upstreams        []string `json:"upstream_dns"`
	BootstrapDNS     []string `json:"bootstrap_dns"`
	FallbackDNS      []string `json:"fallback_dns"`
	PrivateUpstreams []string `json:"private_upstream"`
}

type protectionJSON struct {
	Enabled  bool `json:"enabled"`
	Duration uint `json:"duration"`
}

type accessListJSON struct {
	AllowedClients    []string `json:"allowed_clients"`
	DisallowedClients []string `json:"disallowed_clients"`
	BlockedHosts      []string `json:"blocked_hosts"`
}

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"jsonDNSConfig":  func() any { return &jsonDNSConfig{} },
		"upstreamJSON":   func() any { return &upstreamJSON{} },
		"protectionJSON": func() any { return &protectionJSON{} },
		"accessListJSON": func() any { return &accessListJSON{} },
	}
}
