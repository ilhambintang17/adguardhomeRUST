package dnsforwardoracle_test

import (
	"context"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/arpdb"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsforward"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/querylog"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/miekg/dns"
)

type queryLogCapture struct {
	querylog.QueryLog
	entry *querylog.AddParams
}

func (q *queryLogCapture) Add(p *querylog.AddParams)                     { q.entry = p }
func (*queryLogCapture) ShouldLog(string, uint16, uint16, []string) bool { return true }

type statsCapture struct {
	stats.Interface
	entry *stats.Entry
}

func (s *statsCapture) Update(e *stats.Entry)                           { s.entry = e }
func (*statsCapture) ShouldCount(string, uint16, uint16, []string) bool { return true }

type emptyForwardDHCP struct{}

func (emptyForwardDHCP) HostByIP(netip.Addr) string { return "" }
func (emptyForwardDHCP) IPByHost(string) netip.Addr { return netip.Addr{} }
func (emptyForwardDHCP) Enabled() bool              { return false }

func TestDNSForwardQueryLogAndStatsOracle(t *testing.T) {
	ctx := context.Background()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	upstream := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(req)
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: req.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("192.0.2.9").To4(),
			})
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = upstream.ActivateAndServe() }()
	t.Cleanup(func() { _ = upstream.Shutdown() })

	qlog := &queryLogCapture{}
	stat := &statsCapture{}
	dfilter, err := filtering.New(&filtering.Config{
		Logger:               slogutil.NewDiscardLogger(),
		DataDir:              t.TempDir(),
		BlockingMode:         filtering.BlockingModeDefault,
		ApplyClientFiltering: func(string, netip.Addr, *filtering.Settings) {},
		BlockedServices:      &filtering.BlockedServices{Schedule: schedule.EmptyWeekly()},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dfilter.Close()
	clients, err := client.NewStorage(ctx, &client.StorageConfig{
		BaseLogger:             slogutil.NewDiscardLogger(),
		Logger:                 slogutil.NewDiscardLogger(),
		Clock:                  timeutil.SystemClock{},
		DHCP:                   client.EmptyDHCP{},
		ARPDB:                  arpdb.Empty{},
		ARPClientsUpdatePeriod: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := clients.Shutdown(ctx); err != nil {
			t.Errorf("shutting down client storage: %v", err)
		}
	}()
	srv, err := dnsforward.NewServer(dnsforward.DNSCreateParams{
		DNSFilter:   dfilter,
		Stats:       stat,
		QueryLog:    qlog,
		DHCPServer:  emptyForwardDHCP{},
		PrivateNets: netutil.SubnetSetFunc(netutil.IsLocallyServed),
		Logger:      slogutil.NewDiscardLogger(),
		TLSManager:  aghtls.EmptyManager{},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.Prepare(ctx, &dnsforward.ServerConfig{
		UDPListenAddrs:  []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1)}},
		TCPListenAddrs:  []*net.TCPAddr{},
		UpstreamTimeout: 2 * time.Second,
		ServePlainDNS:   true,
		TLSConf:         &dnsforward.TLSConfig{},
		Config: dnsforward.Config{
			ClientsContainer: clients,
			UpstreamMode:     proxy.UpstreamModeLoadBalance,
			UpstreamDNS:      []string{pc.LocalAddr().String()},
			EDNSClientSubnet: &dnsforward.EDNSClientSubnet{Enabled: false},
		},
	}); err != nil {
		t.Fatal(err)
	}
	defer srv.Close(ctx)

	req := new(dns.Msg)
	req.SetQuestion("oracle.example.", dns.TypeA)
	pctx := &proxy.DNSContext{
		Proto: proxy.ProtoUDP,
		Req:   req,
		Addr:  netip.MustParseAddrPort("127.0.0.1:53000"),
	}
	serveCtx := slogutil.ContextWithLogger(ctx, slogutil.NewDiscardLogger())
	if err := srv.ServeDNS(serveCtx, nil, pctx); err != nil {
		t.Fatal(err)
	}
	if pctx.Res == nil || len(pctx.Res.Answer) != 1 || pctx.Res.Answer[0].String() != "oracle.example.\t60\tIN\tA\t192.0.2.9" {
		t.Fatalf("DNS response = %+v", pctx.Res)
	}
	if qlog.entry == nil || qlog.entry.Question == nil || qlog.entry.Question.Question[0].Name != "oracle.example." {
		t.Fatalf("querylog capture = %+v", qlog.entry)
	}
	if stat.entry == nil || stat.entry.Domain != "oracle.example" || stat.entry.Result != stats.RNotFiltered {
		t.Fatalf("stats capture = %+v", stat.entry)
	}
}
