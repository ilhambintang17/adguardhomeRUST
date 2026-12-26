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
	Filters []struct {
		ID      int64 `yaml:"id"`
		Enabled bool  `yaml:"enabled"`
	} `yaml:"filters"`
	Filtering struct {
		ProtectionEnabled  bool   `yaml:"protection_enabled"`
		FilteringEnabled   bool   `yaml:"filtering_enabled"`
		BlockedResponseTTL uint32 `yaml:"blocked_response_ttl"`
	} `yaml:"filtering"`
}

type sliceHandler struct {
	engine  *urlfilter.DNSEngine
	enabled bool
	ttl     uint32
}

func (h *sliceHandler) ServeDNS(ctx context.Context, p *proxy.Proxy, dctx *proxy.DNSContext) error {
	req := dctx.Req
	if h.enabled && len(req.Question) > 0 {
		q := req.Question[0]
		host := strings.TrimSuffix(strings.ToLower(q.Name), ".")
		if res, matched := h.engine.MatchRequest(&urlfilter.DNSRequest{
			Hostname: host,
			DNSType:  q.Qtype,
		}); matched && res.NetworkRule != nil && !res.NetworkRule.Whitelist {
			dctx.Res = defaultBlockReply(req, q, h.ttl)
			return nil
		}
	}
	return p.Resolve(ctx, dctx)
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

	var lists []filterlist.Interface
	for _, f := range cfg.Filters {
		if !f.Enabled {
			continue
		}
		p := filepath.Join(*workDir, "data", "filters", fmt.Sprintf("%d.txt", f.ID))
		fl, err := filterlist.NewFile(&filterlist.FileConfig{
			Path:           p,
			ID:             rules.ListID(f.ID),
			IgnoreCosmetic: true,
		})
		must(err)
		defer func() { _ = fl.Close() }()
		lists = append(lists, fl)
	}

	storage, err := filterlist.NewRuleStorage(lists)
	must(err)
	engine := urlfilter.NewDNSEngine(storage)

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
			engine:  engine,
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

func defaultBlockReply(req *dns.Msg, q dns.Question, ttl uint32) *dns.Msg {
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.RecursionAvailable = true
	switch q.Qtype {
	case dns.TypeA:
		resp.Answer = []dns.RR{&dns.A{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: ttl},
			A:   net.IPv4zero,
		}}
	case dns.TypeAAAA:
		resp.Answer = []dns.RR{&dns.AAAA{
			Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: ttl},
			AAAA: net.IPv6zero,
		}}
	}
	return resp
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "goslice:", err)
		os.Exit(1)
	}
}
