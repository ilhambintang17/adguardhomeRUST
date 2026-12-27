// Command goslice is a thin Go equivalent of M1 (agh-slice): urlfilter +
// dnsproxy only, without HTTP control UI, querylog, or statistics.
package main

import (
	"context"
	"crypto/tls"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"slices"
	"strings"
	"syscall"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/c2h5oh/datasize"
	"github.com/miekg/dns"
	"go.yaml.in/yaml/v4"
)

type sliceConfig struct {
	DNS struct {
		BindHosts    []string `yaml:"bind_hosts"`
		Port         int      `yaml:"port"`
		UpstreamDNS  []string `yaml:"upstream_dns"`
		CacheEnabled bool     `yaml:"cache_enabled"`
		CacheSize    uint64   `yaml:"cache_size"`
	} `yaml:"dns"`
	TLS struct {
		Enabled         bool   `yaml:"enabled"`
		PortHTTPS       int    `yaml:"port_https"`
		PortDNSOverTLS  int    `yaml:"port_dns_over_tls"`
		CertificatePath string `yaml:"certificate_path"`
		PrivateKeyPath  string `yaml:"private_key_path"`
	} `yaml:"tls"`
	Filters          []filterConfig `yaml:"filters"`
	WhitelistFilters []filterConfig `yaml:"whitelist_filters"`
	Filtering        struct {
		ProtectionEnabled  bool   `yaml:"protection_enabled"`
		FilteringEnabled   bool   `yaml:"filtering_enabled"`
		BlockedResponseTTL uint32 `yaml:"blocked_response_ttl"`
		BlockingMode       string `yaml:"blocking_mode"`
	} `yaml:"filtering"`
}

type filterConfig struct {
	ID      int64 `yaml:"id"`
	Enabled bool  `yaml:"enabled"`
}

// newEngine loads the enabled lists from the work directory.
func newEngine(workDir string, filters []filterConfig) (engine *urlfilter.DNSEngine) {
	var lists []filterlist.Interface
	for _, f := range filters {
		if !f.Enabled {
			continue
		}

		fl, err := filterlist.NewFile(&filterlist.FileConfig{
			Path:           filepath.Join(workDir, "data", "filters", fmt.Sprintf("%d.txt", f.ID)),
			ID:             rules.ListID(f.ID),
			IgnoreCosmetic: true,
		})
		must(err)
		lists = append(lists, fl)
	}

	storage, err := filterlist.NewRuleStorage(lists)
	must(err)

	return urlfilter.NewDNSEngine(storage)
}

type sliceHandler struct {
	engine  *urlfilter.DNSEngine
	allow   *urlfilter.DNSEngine
	enabled bool
	ttl     uint32
}

func (h *sliceHandler) ServeDNS(ctx context.Context, p *proxy.Proxy, dctx *proxy.DNSContext) error {
	req := dctx.Req
	if h.enabled && len(req.Question) > 0 {
		if res := h.filtered(req); res != nil {
			dctx.Res = res

			return nil
		}
	}

	return p.Resolve(ctx, dctx)
}

// filtered returns the reply for a filtered question in the default blocking
// mode, as CheckHost and genDNSFilterMessage of AdGuard Home decide it, or nil.
func (h *sliceHandler) filtered(req *dns.Msg) (resp *dns.Msg) {
	q := req.Question[0]
	ufReq := &urlfilter.DNSRequest{
		Hostname: strings.ToLower(strings.TrimSuffix(q.Name, ".")),
		DNSType:  q.Qtype,
	}
	if ufReq.Hostname == "" {
		return nil
	}

	if _, ok := h.allow.MatchRequest(ufReq); ok {
		return nil
	}

	res, ok := h.engine.MatchRequest(ufReq)
	if !ok {
		return nil
	}

	// Only hosts-file rules of the asked family give addresses.
	var hostRules []*rules.HostRule
	switch {
	case res.NetworkRule != nil:
		if res.NetworkRule.Whitelist {
			return nil
		}
	case len(res.HostRulesV4) == 0 && len(res.HostRulesV6) == 0:
		return nil
	case q.Qtype == dns.TypeA:
		hostRules = res.HostRulesV4
	case q.Qtype == dns.TypeAAAA:
		hostRules = res.HostRulesV6
	}

	var ips []netip.Addr
	for _, r := range hostRules {
		if !slices.Contains(ips, r.IP) {
			ips = append(ips, r.IP)
		}
	}

	return h.blockReply(req, ips)
}

// blockReply builds the reply of AdGuard Home's default blocking mode.
func (h *sliceHandler) blockReply(req *dns.Msg, ips []netip.Addr) (resp *dns.Msg) {
	q := req.Question[0]
	resp = (&dns.Msg{}).SetReply(req)
	resp.RecursionAvailable = true
	resp.Compress = true
	if opt := req.IsEdns0(); opt != nil {
		resp.SetEdns0(opt.UDPSize(), opt.Do())
	}

	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: h.ttl}
	switch q.Qtype {
	case dns.TypeA:
		if len(ips) == 0 {
			ips = []netip.Addr{netip.IPv4Unspecified()}
		}

		for _, ip := range ips {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: hdr, A: ip.AsSlice()})
		}
	case dns.TypeAAAA:
		if len(ips) == 0 {
			ips = []netip.Addr{netip.IPv6Unspecified()}
		}

		for _, ip := range ips {
			resp.Answer = append(resp.Answer, &dns.AAAA{Hdr: hdr, AAAA: ip.AsSlice()})
		}
	case dns.TypeHTTPS:
		// An empty answer, without an authority section.
	default:
		resp.Ns = []dns.RR{h.soa(q.Name)}
	}

	return resp
}

// soa is the authority record of AdGuard Home's negative replies.
func (h *sliceHandler) soa(zone string) (rr dns.RR) {
	const defaultTTL = 3600

	soa := &dns.SOA{
		Refresh: 1800,
		Retry:   900,
		Expire:  604800,
		Minttl:  86400,
		Ns:      "fake-for-negative-caching.adguard.com.",
		Serial:  100500,
		Hdr:     dns.RR_Header{Name: zone, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: h.ttl},
		Mbox:    "hostmaster.",
	}
	if soa.Hdr.Ttl == 0 {
		soa.Hdr.Ttl = defaultTTL
	}

	if zone != "." {
		soa.Mbox += zone
	}

	return soa
}

func main() {
	confPath := flag.String("c", "AdGuardHome.yaml", "config path")
	workDir := flag.String("w", ".", "work dir")
	_ = flag.Bool("no-check-update", false, "")
	_ = flag.Bool("no-permcheck", false, "")
	flag.Parse()

	data, err := os.ReadFile(*confPath)
	must(err)
	var cfg sliceConfig
	must(yaml.Unmarshal(data, &cfg))

	// The slice has only the default mode; another would be answered wrongly.
	if m := cfg.Filtering.BlockingMode; m != "" && m != "default" {
		must(fmt.Errorf("blocking_mode: %q is not supported", m))
	}

	var ups []upstream.Upstream
	for _, u := range cfg.DNS.UpstreamDNS {
		up, err := upstream.AddressToUpstream(u, &upstream.Options{Logger: slogutil.NewDiscardLogger()})
		must(err)
		ups = append(ups, up)
	}

	pconf := &proxy.Config{
		Logger:         slog.New(slog.DiscardHandler),
		UpstreamConfig: &proxy.UpstreamConfig{Upstreams: ups},
		CacheEnabled:   cfg.DNS.CacheEnabled,
		CacheSizeBytes: datasize.ByteSize(cfg.DNS.CacheSize),
		RequestHandler: &sliceHandler{
			engine:  newEngine(*workDir, cfg.Filters),
			allow:   newEngine(*workDir, cfg.WhitelistFilters),
			enabled: cfg.Filtering.ProtectionEnabled && cfg.Filtering.FilteringEnabled,
			ttl:     cfg.Filtering.BlockedResponseTTL,
		},
	}

	hosts := cfg.DNS.BindHosts
	if len(hosts) == 0 {
		hosts = []string{"127.0.0.1"}
	}
	for _, h := range hosts {
		ip := net.ParseIP(h)
		pconf.UDPListenAddr = append(pconf.UDPListenAddr, &net.UDPAddr{IP: ip, Port: cfg.DNS.Port})
		pconf.TCPListenAddr = append(pconf.TCPListenAddr, &net.TCPAddr{IP: ip, Port: cfg.DNS.Port})
		if cfg.TLS.Enabled {
			if cfg.TLS.PortDNSOverTLS > 0 {
				pconf.TLSListenAddr = append(pconf.TLSListenAddr, &net.TCPAddr{IP: ip, Port: cfg.TLS.PortDNSOverTLS})
			}
			if cfg.TLS.PortHTTPS > 0 {
				ap := netip.AddrPortFrom(netip.MustParseAddr(h), uint16(cfg.TLS.PortHTTPS))
				if pconf.HTTPConfig == nil {
					pconf.HTTPConfig = &proxy.HTTPConfig{}
				}
				pconf.HTTPConfig.ListenAddresses = append(pconf.HTTPConfig.ListenAddresses, ap)
			}
		}
	}

	if cfg.TLS.Enabled && cfg.TLS.CertificatePath != "" && cfg.TLS.PrivateKeyPath != "" {
		cert, err := tls.LoadX509KeyPair(cfg.TLS.CertificatePath, cfg.TLS.PrivateKeyPath)
		must(err)
		pconf.TLSConfig = &tls.Config{Certificates: []tls.Certificate{cert}, MinVersion: tls.VersionTLS12}
	}

	prx, err := proxy.New(pconf)
	must(err)
	ctx := context.Background()
	must(prx.Start(ctx))

	sig := make(chan os.Signal, 1)
	signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
	<-sig
	must(prx.Shutdown(ctx))
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "goslice:", err)
		os.Exit(1)
	}
}
