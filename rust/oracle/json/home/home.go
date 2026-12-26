// Package home has copies of the unexported JSON types of the package with the
// same name, since their names are a part of the error messages.
package home

import (
	"encoding/json"
	"net/netip"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/AdGuardHome/internal/whois"
)

type tlsConfigStatus struct {
	Subject           string    `json:"subject,omitempty"`
	Issuer            string    `json:"issuer,omitempty"`
	KeyType           string    `json:"key_type,omitempty"`
	NotBefore         time.Time `json:"not_before"`
	NotAfter          time.Time `json:"not_after"`
	WarningValidation string    `json:"warning_validation,omitempty"`
	DNSNames          []string  `json:"dns_names"`
	ValidCert         bool      `json:"valid_cert"`
	ValidChain        bool      `json:"valid_chain"`
	ValidKey          bool      `json:"valid_key"`
	ValidPair         bool      `json:"valid_pair"`
}

type tlsConfigSettings struct {
	CertificateChain   string `json:"certificate_chain"`
	CertificatePath    string `json:"certificate_path"`
	DNSCryptConfigFile string `json:"dnscrypt_config_file"`
	ServerName         string `json:"server_name,omitempty"`
	PrivateKey         string `json:"private_key"`
	PrivateKeyPath     string `json:"private_key_path"`
	PortDNSCrypt       uint16 `json:"port_dnscrypt"`
	PortDNSOverQUIC    uint16 `json:"port_dns_over_quic,omitempty"`
	PortDNSOverTLS     uint16 `json:"port_dns_over_tls,omitempty"`
	PortHTTPS          uint16 `json:"port_https,omitempty"`
	Enabled            bool   `json:"enabled"`
	ForceHTTPS         bool   `json:"force_https"`
}

type tlsConfig struct {
	*tlsConfigStatus     `json:",inline"`
	tlsConfigSettingsExt `json:",inline"`
}

type tlsConfigSettingsExt struct {
	tlsConfigSettings `json:",inline"`
	PrivateKeySaved   bool            `json:"private_key_saved"`
	ServePlainDNS     aghalg.NullBool `json:"serve_plain_dns"`
}

type clientJSON struct {
	Disallowed               *bool                       `json:"disallowed,omitempty"`
	DisallowedRule           *string                     `json:"disallowed_rule,omitempty"`
	WHOIS                    *whois.Info                 `json:"whois_info,omitempty"`
	SafeSearchConf           *filtering.SafeSearchConfig `json:"safe_search"`
	Schedule                 *schedule.Weekly            `json:"blocked_services_schedule"`
	Name                     string                      `json:"name"`
	BlockedServices          []string                    `json:"blocked_services"`
	IDs                      []string                    `json:"ids"`
	Tags                     []string                    `json:"tags"`
	Upstreams                []string                    `json:"upstreams"`
	FilteringEnabled         bool                        `json:"filtering_enabled"`
	ParentalEnabled          bool                        `json:"parental_enabled"`
	SafeBrowsingEnabled      bool                        `json:"safebrowsing_enabled"`
	UseGlobalBlockedServices bool                        `json:"use_global_blocked_services"`
	UseGlobalSettings        bool                        `json:"use_global_settings"`
	IgnoreQueryLog           aghalg.NullBool             `json:"ignore_querylog"`
	IgnoreStatistics         aghalg.NullBool             `json:"ignore_statistics"`
	UpstreamsCacheSize       uint32                      `json:"upstreams_cache_size"`
	UpstreamsCacheEnabled    aghalg.NullBool             `json:"upstreams_cache_enabled"`
}

type updateJSON struct {
	Name string     `json:"name"`
	Data clientJSON `json:"data"`
}

type searchClientJSON struct {
	ID string `json:"id"`
}

type searchQueryJSON struct {
	Clients []searchClientJSON `json:"clients"`
}

type profileJSON struct {
	Name     string          `json:"name"`
	Language string          `json:"language"`
	Theme    configmgr.Theme `json:"theme"`
}

type loginJSON struct {
	Name     string `json:"name"`
	Password string `json:"password"`
}

type checkConfReqEnt struct {
	IP      netip.Addr `json:"ip"`
	Port    uint16     `json:"port"`
	Autofix bool       `json:"autofix"`
}

type checkConfReq struct {
	Web         checkConfReqEnt `json:"web"`
	DNS         checkConfReqEnt `json:"dns"`
	Language    string          `json:"language"`
	SetStaticIP bool            `json:"set_static_ip"`
}

type applyConfigReqEnt struct {
	IP   netip.Addr `json:"ip"`
	Port uint16     `json:"port"`
}

type applyConfigReq struct {
	Language string            `json:"language"`
	Password string            `json:"password"`
	Username string            `json:"username"`
	Web      applyConfigReqEnt `json:"web"`
	DNS      applyConfigReqEnt `json:"dns"`
}

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"clientJSON":      func() any { return &clientJSON{} },
		"updateJSON":      func() any { return &updateJSON{} },
		"searchQueryJSON": func() any { return &searchQueryJSON{} },
		"profileJSON":     func() any { return &profileJSON{} },
		"loginJSON":       func() any { return &loginJSON{} },
		"checkConfReq":    func() any { return &checkConfReq{} },
		"applyConfigReq":  func() any { return &applyConfigReq{} },
		// The handler decodes into a pointer to a pointer.
		"tlsConfigSettingsExt": func() any { v := &tlsConfigSettingsExt{}; return &v },
		// Go can't decode into the embedded pointer, so the status is a member.
		"tlsConfig": func() any { return &tlsConfigInput{} },
		"recheck": func() any {
			return &struct {
				Recheck bool `json:"recheck_now"`
			}{}
		},
	}
}

// tlsConfigInput is encoded as a [tlsConfig].
type tlsConfigInput struct {
	Status   *tlsConfigStatus     `json:"status"`
	Settings tlsConfigSettingsExt `json:"settings"`
}

// MarshalJSON implements the [json.Marshaler] interface.
func (c *tlsConfigInput) MarshalJSON() ([]byte, error) {
	return json.Marshal(tlsConfig{tlsConfigStatus: c.Status, tlsConfigSettingsExt: c.Settings})
}
