package main

import (
	"bytes"
	"context"
	"fmt"
	"net/netip"
	"path/filepath"
	"time"
	"uuid"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/AdGuardHome/internal/configmigrate"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/AdguardTeam/golibs/validate"
	yaml "go.yaml.in/yaml/v4"
)

// loadConfig mirrors the unexported configuration structure and parseConfig of
// internal/home/config.go.  The fixed home_config cases check the original.
type loadConfig struct {
	HTTPConfig       configmgr.HTTPConfig       `yaml:"http"`
	Users            configmgr.WebUsers         `yaml:"users"`
	AuthAttempts     uint                       `yaml:"auth_attempts"`
	AuthBlockMin     uint                       `yaml:"block_auth_min"`
	ProxyURL         string                     `yaml:"http_proxy"`
	Language         string                     `yaml:"language"`
	Theme            string                     `yaml:"theme"`
	DNS              configmgr.DNSConfig        `yaml:"dns"`
	TLS              configmgr.TLSConfig        `yaml:"tls"`
	QueryLog         configmgr.QueryLogConfig   `yaml:"querylog"`
	Stats            configmgr.StatsConfig      `yaml:"statistics"`
	Filters          []filtering.FilterYAML     `yaml:"filters"`
	WhitelistFilters []filtering.FilterYAML     `yaml:"whitelist_filters"`
	UserRules        []string                   `yaml:"user_rules"`
	DHCP             *configmgr.DHCPConfig      `yaml:"dhcp"`
	Filtering        *configmgr.FilteringConfig `yaml:"filtering"`
	Clients          *configmgr.ClientsConfig   `yaml:"clients"`
	Log              *configmgr.LogConfig       `yaml:"log"`
	OSConfig         *configmgr.OSConfig        `yaml:"os"`
	SchemaVersion    uint                       `yaml:"schema_version"`
	UnsafeURL        bool                       `yaml:"unsafe_use_custom_update_index_url,omitempty"`
}

func newLoadConfig() *loadConfig {
	return &loadConfig{
		AuthAttempts: 5,
		AuthBlockMin: 15,
		HTTPConfig: configmgr.HTTPConfig{
			DoH: &configmgr.DoHConfig{Routes: []string{
				"GET /dns-query", "POST /dns-query",
				"GET /dns-query/{ClientID}", "POST /dns-query/{ClientID}",
			}},
			Pprof:      &configmgr.HTTPPprofConfig{Port: 6060},
			Address:    netip.AddrPortFrom(netip.IPv4Unspecified(), 3000),
			SessionTTL: timeutil.Duration(30 * timeutil.Day),
		},
		DNS: configmgr.DNSConfig{
			EDNSClientSubnet: &configmgr.EDNSClientSubnet{},
			PendingRequests:  &configmgr.PendingRequests{Enabled: true},
			UpstreamMode:     proxy.UpstreamModeLoadBalance,
			BindHosts:        []netip.Addr{netip.IPv4Unspecified()},
			TrustedProxies: []netutil.Prefix{
				{Prefix: netip.MustParsePrefix("127.0.0.0/8")},
				{Prefix: netip.MustParsePrefix("::1/128")},
			},
			CacheOptimisticAnswerTTL: timeutil.Duration(30 * time.Second),
			CacheOptimisticMaxAge:    timeutil.Duration(12 * time.Hour),
			FastestTimeout:           timeutil.Duration(time.Second),
			UpstreamTimeout:          timeutil.Duration(10 * time.Second),
			MaxGoroutines:            300,
			RatelimitSubnetLenIPv4:   24,
			RatelimitSubnetLenIPv6:   56,
			CacheSize:                4 * 1024 * 1024,
			Ratelimit:                20,
			Port:                     53,
			CacheEnabled:             true,
			EnableDNSSEC:             true,
			HandleDDR:                true,
			HostsFileEnabled:         true,
			RefuseAny:                true,
			ServePlainDNS:            true,
			UsePrivateRDNS:           true,
		},
		TLS: configmgr.TLSConfig{PortHTTPS: 443, PortDNSOverTLS: 853, PortDNSOverQUIC: 853},
		QueryLog: configmgr.QueryLogConfig{
			Ignored: []string{}, Interval: timeutil.Duration(90 * timeutil.Day),
			MemSize: 1000, Enabled: true, FileEnabled: true,
		},
		Stats: configmgr.StatsConfig{
			Ignored: []string{}, Interval: timeutil.Duration(timeutil.Day), Enabled: true,
		},
		Filters: []filtering.FilterYAML{{
			Filter: filtering.Filter{ID: 1}, Enabled: true,
			URL:  "https://adguardteam.github.io/HostlistsRegistry/assets/filter_1.txt",
			Name: "AdGuard DNS filter",
		}, {
			Filter: filtering.Filter{ID: 2},
			URL:    "https://adguardteam.github.io/HostlistsRegistry/assets/filter_2.txt",
			Name:   "AdAway Default Blocklist",
		}},
		Filtering: &configmgr.FilteringConfig{
			BlockedServices: &configmgr.BlockedServices{Schedule: schedule.EmptyWeekly(), IDs: []string{}},
			SafeSearchConf: &configmgr.SafeSearch{
				Bing: true, DuckDuckGo: true, Ecosia: true, Google: true,
				Pixabay: true, Yandex: true, YouTube: true,
			},
			BlockingMode:               "default",
			ParentalBlockHost:          "family-block.dns.adguard.com",
			SafeBrowsingBlockHost:      "standard-block.dns.adguard.com",
			MaxHTTPSize:                rulelist.DefaultMaxRuleListSize,
			CacheTime:                  30,
			ParentalCacheSize:          1024 * 1024,
			SafeBrowsingCacheSize:      1024 * 1024,
			SafeSearchCacheSize:        1024 * 1024,
			BlockedResponseTTL:         10,
			FiltersUpdateIntervalHours: 24,
			FilteringEnabled:           true,
			ProtectionEnabled:          true,
			RewritesEnabled:            true,
		},
		DHCP: &configmgr.DHCPConfig{
			Conf4:           &configmgr.DHCPv4Config{ICMPTimeout: 1000, LeaseDuration: 86400},
			Conf6:           &configmgr.DHCPv6Config{LeaseDuration: 86400},
			LocalDomainName: "lan",
		},
		Clients: &configmgr.ClientsConfig{Sources: &configmgr.ClientSourcesConfig{
			WHOIS: true, ARP: true, RDNS: true, DHCP: true, HostsFile: true,
		}},
		OSConfig:      &configmgr.OSConfig{},
		SchemaVersion: configmigrate.LastSchemaVersion,
		Theme:         "auto",
	}
}

var languages = map[string]bool{
	"ar": true, "be": true, "bg": true, "cs": true, "da": true, "de": true, "en": true,
	"es": true, "fa": true, "fi": true, "fr": true, "hr": true, "hu": true, "id": true,
	"it": true, "ja": true, "ko": true, "nl": true, "no": true, "pl": true, "pt-br": true,
	"pt-pt": true, "ro": true, "ru": true, "si-lk": true, "sk": true, "sl": true,
	"sr-cs": true, "sv": true, "th": true, "tr": true, "uk": true, "vi": true,
	"zh-cn": true, "zh-hk": true, "zh-tw": true,
}

func assignUIDs(seen map[rulelist.UID]bool, flts []filtering.FilterYAML) error {
	for i, f := range flts {
		uid := f.UID
		if uid == (rulelist.UID{}) {
			uid = rulelist.UID(uuid.NewV7())
			flts[i].UID = uid
		} else if seen[uid] {
			return fmt.Errorf("filters: at index %d: duplicate uid %s", i, uid)
		}
		seen[uid] = true
	}

	return nil
}

func (c *loadConfig) validate() (err error) {
	var errs []error
	errs = validate.Append(errs, "clients", c.Clients)
	errs = validate.Append(errs, "dhcp", c.DHCP)
	errs = validate.Append(errs, "filtering", c.Filtering)
	errs = validate.Append(errs, "http", &c.HTTPConfig)
	errs = validate.Append(errs, "os", c.OSConfig)
	errs = validate.Append(errs, "theme", configmgr.Theme(c.Theme))
	errs = validate.Append(errs, "tls", &c.TLS)
	errs = validate.Append(errs, "users", c.Users)
	if len(errs) > 0 {
		return errors.Join(errs...)
	}

	if !c.HTTPConfig.Address.IsValid() {
		return errors.Error("http.address is not a valid ip address")
	}
	for i, addr := range c.DNS.BindHosts {
		if !addr.IsValid() {
			return fmt.Errorf("dns.bind_hosts at index %d is not a valid ip address", i)
		}
	}

	tcp, udp := aghalg.UniqChecker[uint16]{}, aghalg.UniqChecker[uint16]{}
	add := func(uc aghalg.UniqChecker[uint16], ports ...uint16) {
		for _, p := range ports {
			if p != 0 {
				uc.Add(p)
			}
		}
	}
	add(tcp, c.HTTPConfig.Address.Port())
	add(udp, c.DNS.Port)
	if c.TLS.Enabled {
		add(tcp, c.TLS.PortHTTPS, c.TLS.PortDNSOverTLS, c.TLS.PortDNSCrypt)
		add(udp, c.TLS.PortDNSOverQUIC, c.TLS.PortDNSCrypt)
		if c.DNS.ServeHTTP3 {
			add(udp, c.TLS.PortHTTPS)
		}
	}
	errs = nil
	if err = tcp.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("validating tcp ports: %w", err))
	}
	if err = udp.Validate(); err != nil {
		errs = append(errs, fmt.Errorf("validating udp ports: %w", err))
	}
	if err = errors.Join(errs...); err != nil {
		return err
	}

	if !filtering.ValidateUpdateIvl(c.Filtering.FiltersUpdateIntervalHours) {
		c.Filtering.FiltersUpdateIntervalHours = 24
	}
	if c.Language != "" && !languages[c.Language] {
		c.Language = ""
	}

	return nil
}

// runLoad loads body as the startup code does and encodes the result.
func runLoad(req request) (res any, err error) {
	conf := newLoadConfig()

	// readLogSettings.
	pre := &loadConfig{}
	_ = yaml.Unmarshal(req.Body, pre)
	if pre.Log == nil {
		conf.Log = &configmgr.LogConfig{Enabled: true, MaxAge: 3, MaxSize: 100}
	} else {
		l := *pre.Log
		conf.Log = &l
	}

	m := configmigrate.New(&configmigrate.Config{
		Logger:           discardLogger,
		WorkingDir:       "/nonexistent",
		DataDir:          filepath.Join(req.DataDir, "data"),
		LegacyNoEtcHosts: req.LegacyNoEtcHosts,
	})
	body, _, err := m.Migrate(context.Background(), req.Body, configmigrate.LastSchemaVersion)
	if err != nil {
		return nil, err
	}
	if err = yaml.Unmarshal(body, &conf); err != nil {
		return nil, err
	}
	seen := map[rulelist.UID]bool{}
	if err = assignUIDs(seen, conf.Filters); err != nil {
		return nil, fmt.Errorf("assigning blocklist filter uids: %w", err)
	}
	if err = assignUIDs(seen, conf.WhitelistFilters); err != nil {
		return nil, fmt.Errorf("assigning allowlist filter uids: %w", err)
	}
	if err = conf.validate(); err != nil {
		return nil, err
	}
	if conf.DNS.UpstreamTimeout == 0 {
		conf.DNS.UpstreamTimeout = timeutil.Duration(10 * time.Second)
	}

	buf := &bytes.Buffer{}
	enc := yaml.NewEncoder(buf)
	enc.SetIndent(2)
	if err = enc.Encode(conf); err != nil {
		return nil, fmt.Errorf("generating config file: %w", err)
	}

	return buf.Bytes(), nil
}

// runYAML decodes body into an arbitrary value and encodes it again.
func runYAML(body []byte) (res any, err error) {
	var v any
	if err = yaml.Unmarshal(body, &v); err != nil {
		return nil, err
	}
	buf := &bytes.Buffer{}
	enc := yaml.NewEncoder(buf)
	enc.SetIndent(2)
	if err = enc.Encode(v); err != nil {
		return nil, err
	}

	return buf.Bytes(), nil
}
