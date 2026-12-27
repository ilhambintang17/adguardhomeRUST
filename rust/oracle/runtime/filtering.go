package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/hashprefix"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/safesearch"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/hostsfile"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

var initBlockedOnce sync.Once

func initBlockedServicesOnce() {
	initBlockedOnce.Do(func() {
		filtering.InitModule(context.Background(), discardLogger)
	})
}

type stubHashUpstream struct {
	addr    string
	blocked map[[4]byte][32]byte // prefix hex/raw -> full sha256
}

func newStubHashUpstream(addr string, blockedHosts []string) *stubHashUpstream {
	u := &stubHashUpstream{
		addr:    addr,
		blocked: make(map[[4]byte][32]byte),
	}
	for _, h := range blockedHosts {
		h = strings.ToLower(strings.TrimSuffix(h, "."))
		sum := sha256.Sum256([]byte(h))
		var key [4]byte
		copy(key[:], sum[:4])
		u.blocked[key] = sum
	}
	return u
}

func (u *stubHashUpstream) Exchange(_ context.Context, req *dns.Msg) (*dns.Msg, error) {
	resp := new(dns.Msg)
	resp.SetReply(req)
	if len(req.Question) == 0 {
		return resp, nil
	}
	labels := dns.SplitDomainName(req.Question[0].Name)
	var found []string
	for _, lbl := range labels {
		if len(lbl) != 4 {
			continue
		}
		raw, err := hex.DecodeString(lbl)
		if err != nil || len(raw) != 2 {
			continue
		}
		for _, full := range u.blocked {
			if full[0] == raw[0] && full[1] == raw[1] {
				found = append(found, hex.EncodeToString(full[:]))
			}
		}
	}
	if len(found) > 0 {
		resp.Answer = append(resp.Answer, &dns.TXT{
			Hdr: dns.RR_Header{
				Name:   req.Question[0].Name,
				Rrtype: dns.TypeTXT,
				Class:  dns.ClassINET,
				Ttl:    60,
			},
			Txt: found,
		})
	}
	return resp, nil
}

func (u *stubHashUpstream) Address() string { return u.addr }
func (u *stubHashUpstream) Close() error    { return nil }

var _ upstream.Upstream = (*stubHashUpstream)(nil)

type rewriteIn struct {
	Domain  string `json:"domain"`
	Answer  string `json:"answer"`
	Enabled bool   `json:"enabled"`
}

type filterListIn struct {
	ID   int64  `json:"id"`
	Data string `json:"data"`
}

type safeSearchIn struct {
	Enabled    bool `json:"enabled"`
	Bing       bool `json:"bing,omitempty"`
	DuckDuckGo bool `json:"duckduckgo,omitempty"`
	Ecosia     bool `json:"ecosia,omitempty"`
	Google     bool `json:"google,omitempty"`
	Pixabay    bool `json:"pixabay,omitempty"`
	Yandex     bool `json:"yandex,omitempty"`
	YouTube    bool `json:"youtube,omitempty"`
}

type filterCheckReq struct {
	BlockFilters      []filterListIn `json:"block_filters,omitempty"`
	AllowFilters      []filterListIn `json:"allow_filters,omitempty"`
	UserRules         []string       `json:"user_rules,omitempty"`
	Rewrites          []rewriteIn    `json:"rewrites,omitempty"`
	RewritesEnabled   bool           `json:"rewrites_enabled,omitempty"`
	FilteringEnabled  bool           `json:"filtering_enabled"`
	ProtectionEnabled bool           `json:"protection_enabled"`
	BlockedServices   []string       `json:"blocked_services,omitempty"`
	SafeSearch        safeSearchIn   `json:"safesearch,omitempty"`
	SafeBrowsing      []string       `json:"sb_blocked,omitempty"`
	Parental          []string       `json:"parental_blocked,omitempty"`
	SafeBrowsingOn    bool           `json:"safe_browsing_enabled,omitempty"`
	ParentalOn        bool           `json:"parental_enabled,omitempty"`
	BlockingMode      string         `json:"blocking_mode,omitempty"`
	BlockingIPv4      string         `json:"blocking_ipv4,omitempty"`
	BlockingIPv6      string         `json:"blocking_ipv6,omitempty"`
	Host              string         `json:"host"`
	QType             uint16         `json:"qtype"`
	ClientIP          string         `json:"client_ip,omitempty"`
	ClientID          string         `json:"client_id,omitempty"`
	ApplyServiceList  bool           `json:"apply_service_list,omitempty"`
	// EtcHosts is the content of an operating-system hosts file.
	EtcHosts string `json:"etc_hosts,omitempty"`
	// ServiceSchedule is the weekly pause schedule of the blocked services, in
	// the HTTP API form.
	ServiceSchedule json.RawMessage `json:"service_schedule,omitempty"`
}

func buildDNSFilter(
	ctx context.Context,
	dataDir string,
	req filterCheckReq,
	applyClient func(string, netip.Addr, *filtering.Settings),
) (*filtering.DNSFilter, error) {
	initBlockedServicesOnce()

	ssConf := filtering.SafeSearchConfig{
		Enabled:    req.SafeSearch.Enabled,
		Bing:       req.SafeSearch.Bing,
		DuckDuckGo: req.SafeSearch.DuckDuckGo,
		Ecosia:     req.SafeSearch.Ecosia,
		Google:     req.SafeSearch.Google,
		Pixabay:    req.SafeSearch.Pixabay,
		Yandex:     req.SafeSearch.Yandex,
		YouTube:    req.SafeSearch.YouTube,
	}
	ss, err := safesearch.NewDefault(ctx, &safesearch.DefaultConfig{
		Logger:         discardLogger,
		ServicesConfig: &ssConf,
		CacheSize:      4096,
		CacheTTL:       time.Minute,
	})
	if err != nil {
		return nil, err
	}

	var rewrites []*filtering.LegacyRewrite
	for _, rw := range req.Rewrites {
		rewrites = append(rewrites, &filtering.LegacyRewrite{
			Domain:  rw.Domain,
			Answer:  rw.Answer,
			Enabled: rw.Enabled,
		})
	}

	filtersDir := filepath.Join(dataDir, "filters")
	if err = os.MkdirAll(filtersDir, 0o700); err != nil {
		return nil, err
	}

	var filterYAMLs []filtering.FilterYAML
	for _, fl := range req.BlockFilters {
		id := rules.ListID(fl.ID)
		p := filepath.Join(filtersDir, strconv.FormatInt(fl.ID, 10)+".txt")
		if err = os.WriteFile(p, []byte(fl.Data), 0o600); err != nil {
			return nil, err
		}
		filterYAMLs = append(filterYAMLs, filtering.FilterYAML{
			Filter:  filtering.Filter{ID: id},
			URL:     p,
			Enabled: true,
		})
	}
	var allowYAMLs []filtering.FilterYAML
	for _, fl := range req.AllowFilters {
		p := filepath.Join(filtersDir, strconv.FormatInt(fl.ID, 10)+".txt")
		if err = os.WriteFile(p, []byte(fl.Data), 0o600); err != nil {
			return nil, err
		}
		allowYAMLs = append(allowYAMLs, filtering.FilterYAML{
			Filter:  filtering.Filter{ID: rules.ListID(fl.ID)},
			URL:     p,
			Enabled: true,
		})
	}

	sbChecker := hashprefix.New(&hashprefix.Config{
		Logger:    discardLogger,
		Upstream:  newStubHashUpstream("stub-sb", req.SafeBrowsing),
		TXTSuffix: "sb.dns.adguard.com.",
		CacheTime: time.Minute,
		CacheSize: 4096,
	})
	pcChecker := hashprefix.New(&hashprefix.Config{
		Logger:    discardLogger,
		Upstream:  newStubHashUpstream("stub-pc", req.Parental),
		TXTSuffix: "pc.dns.adguard.com.",
		CacheTime: time.Minute,
		CacheSize: 4096,
	})

	mode := filtering.BlockingModeDefault
	if req.BlockingMode != "" {
		mode = filtering.BlockingMode(req.BlockingMode)
	}
	var b4, b6 netip.Addr
	if req.BlockingIPv4 != "" {
		if b4, err = netip.ParseAddr(req.BlockingIPv4); err != nil {
			return nil, err
		}
	}
	if req.BlockingIPv6 != "" {
		if b6, err = netip.ParseAddr(req.BlockingIPv6); err != nil {
			return nil, err
		}
	}

	if applyClient == nil {
		applyClient = func(string, netip.Addr, *filtering.Settings) {}
	}

	sched := schedule.EmptyWeekly()
	if len(req.ServiceSchedule) > 0 {
		if err = json.Unmarshal(req.ServiceSchedule, sched); err != nil {
			return nil, fmt.Errorf("service schedule: %w", err)
		}
	}

	var etcHosts hostsfile.Storage
	if req.EtcHosts != "" {
		// The same steps as aghnet.HostsContainer's refresh, without the file
		// watcher.
		strg, sErr := hostsfile.NewDefaultStorage(ctx, &hostsfile.DefaultStorageConfig{
			Logger: discardLogger,
		})
		if sErr != nil {
			return nil, sErr
		}
		if err = hostsfile.Parse(ctx, strg, strings.NewReader(req.EtcHosts), nil); err != nil {
			return nil, fmt.Errorf("etc_hosts: %w", err)
		}
		etcHosts = strg
	}

	d, err := filtering.New(&filtering.Config{
		Logger:                 discardLogger,
		BlockingMode:           mode,
		BlockingIPv4:           b4,
		BlockingIPv6:           b6,
		DataDir:                dataDir,
		FilteringEnabled:       req.FilteringEnabled,
		ProtectionEnabled:      req.ProtectionEnabled,
		RewritesEnabled:        req.RewritesEnabled,
		Rewrites:               rewrites,
		SafeSearch:             ss,
		SafeSearchConf:         ssConf,
		SafeBrowsingChecker:    sbChecker,
		SafeBrowsingEnabled:    req.SafeBrowsingOn,
		ParentalControlChecker: pcChecker,
		ParentalEnabled:        req.ParentalOn,
		// IP block hosts, so that blocked answers need no upstream lookup.
		ParentalBlockHost:     "192.0.2.201",
		SafeBrowsingBlockHost: "192.0.2.202",
		BlockedServices: &filtering.BlockedServices{
			Schedule: sched,
			IDs:      append([]string{}, req.BlockedServices...),
		},
		ApplyClientFiltering: applyClient,
		EtcHosts:             etcHosts,
		Filters:              filterYAMLs,
		WhitelistFilters:     allowYAMLs,
		UserRules:            append([]string{}, req.UserRules...),
		SafeFSPatterns:       []string{filepath.Join(filtersDir, "*")},
		MaxHTTPSize:          1024 * 1024,
	}, nil)
	if err != nil {
		return nil, err
	}
	d.EnableFilters(false)
	d.SetEnabled(req.FilteringEnabled)
	d.SetProtectionEnabled(req.ProtectionEnabled)
	return d, nil
}

func runFilterCheck(ctx context.Context, req filterCheckReq) (res any, err error) {
	dir, err := os.MkdirTemp("", "agh-runtime-filter-")
	if err != nil {
		return nil, err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); err == nil {
			err = rmErr
		}
	}()

	d, err := buildDNSFilter(ctx, dir, req, nil)
	if err != nil {
		return nil, err
	}
	defer d.Close()

	var cliIP netip.Addr
	if req.ClientIP != "" {
		if cliIP, err = netip.ParseAddr(req.ClientIP); err != nil {
			return nil, err
		}
	}

	setts := d.Settings()
	setts.ProtectionEnabled = req.ProtectionEnabled
	d.ApplyAdditionalFiltering(cliIP, req.ClientID, setts)
	if len(req.BlockedServices) > 0 && req.ApplyServiceList {
		d.ApplyBlockedServicesList(setts, req.BlockedServices)
	}
	if req.QType == 0 {
		req.QType = dns.TypeA
	}
	fres, err := d.CheckHost(req.Host, req.QType, setts)
	if err != nil {
		return nil, err
	}
	return map[string]any{
		"result":  fres,
		"reason":  fres.Reason.String(),
		"matched": fres.Reason.Matched(),
	}, nil
}
