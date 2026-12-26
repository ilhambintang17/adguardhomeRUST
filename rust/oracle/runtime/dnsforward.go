package main

import (
	"context"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/arpdb"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsforward"
	"github.com/AdguardTeam/AdGuardHome/internal/querylog"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/miekg/dns"
)

type stubRecordIn struct {
	Host  string   `json:"host"`
	CNAME string   `json:"cname,omitempty"`
	A     []string `json:"a,omitempty"`
	AAAA  []string `json:"aaaa,omitempty"`
	RCode int      `json:"rcode,omitempty"`
}

type dnsForwardQuery struct {
	Host        string `json:"host"`
	QType       uint16 `json:"qtype"`
	QClass      uint16 `json:"qclass,omitempty"`
	RemoteAddr  string `json:"remote_addr,omitempty"`
	ClientID    string `json:"client_id,omitempty"`
	Private     bool   `json:"private,omitempty"`
	PrivateRDNS string `json:"private_rdns,omitempty"`
	ViaUDP      bool   `json:"via_udp,omitempty"`
}

type dnsForwardReq struct {
	Filtering         filterCheckReq    `json:"filtering"`
	StubRecords       []stubRecordIn    `json:"stub_records,omitempty"`
	DHCPLeases        []dhcpLeaseIn     `json:"dhcp_leases,omitempty"`
	Clients           []persistentIn    `json:"clients,omitempty"`
	LocalDomain       string            `json:"local_domain,omitempty"`
	AllowedClients    []string          `json:"allowed_clients,omitempty"`
	DisallowedClients []string          `json:"disallowed_clients,omitempty"`
	BlockedHosts      []string          `json:"blocked_hosts,omitempty"`
	BogusNXDomain     []string          `json:"bogus_nxdomain,omitempty"`
	AAAADisabled      bool              `json:"aaaa_disabled,omitempty"`
	RefuseAny         bool              `json:"refuse_any,omitempty"`
	HandleDDR         bool              `json:"handle_ddr,omitempty"`
	ServerName        string            `json:"server_name,omitempty"`
	HTTPSPorts        []uint16          `json:"https_ports,omitempty"`
	DNS64Prefixes     []string          `json:"dns64_prefixes,omitempty"`
	Queries           []dnsForwardQuery `json:"queries"`
}

type dnsForwardStepOut struct {
	BlockedClient bool     `json:"blocked_client"`
	BlockedRule   string   `json:"blocked_rule,omitempty"`
	Error         string   `json:"error,omitempty"`
	RCode         int      `json:"rcode"`
	Answers       []string `json:"answers"`
	RawPacket     []byte   `json:"raw_packet,omitempty"`
}

type dnsForwardOut struct {
	Steps       []dnsForwardStepOut `json:"steps"`
	QueryLogRaw string              `json:"querylog_json,omitempty"`
	Stats       any                 `json:"stats,omitempty"`
}

func startStubDNSServer(records []stubRecordIn) (addr string, closeFn func(), err error) {
	byHost := make(map[string]stubRecordIn, len(records))
	for _, r := range records {
		byHost[dns.Fqdn(strings.ToLower(r.Host))] = r
	}

	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return "", nil, err
	}

	srv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			resp := new(dns.Msg)
			resp.SetReply(r)
			if len(r.Question) == 0 {
				_ = w.WriteMsg(resp)
				return
			}
			q := r.Question[0]
			rec, ok := byHost[strings.ToLower(q.Name)]
			if !ok {
				resp.Rcode = dns.RcodeNameError
				_ = w.WriteMsg(resp)
				return
			}
			if rec.RCode != 0 {
				resp.Rcode = rec.RCode
				_ = w.WriteMsg(resp)
				return
			}
			if rec.CNAME != "" {
				resp.Answer = append(resp.Answer, &dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 60},
					Target: dns.Fqdn(rec.CNAME),
				})
			}
			if q.Qtype == dns.TypeA || q.Qtype == dns.TypeANY || rec.CNAME != "" {
				for _, s := range rec.A {
					if ip := net.ParseIP(s).To4(); ip != nil {
						name := q.Name
						if rec.CNAME != "" {
							name = dns.Fqdn(rec.CNAME)
						}
						resp.Answer = append(resp.Answer, &dns.A{
							Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
							A:   ip,
						})
					}
				}
			}
			if q.Qtype == dns.TypeAAAA || q.Qtype == dns.TypeANY {
				for _, s := range rec.AAAA {
					if ip := net.ParseIP(s); ip != nil && ip.To4() == nil {
						resp.Answer = append(resp.Answer, &dns.AAAA{
							Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60},
							AAAA: ip,
						})
					}
				}
			}
			_ = w.WriteMsg(resp)
		}),
	}
	go func() { _ = srv.ActivateAndServe() }()
	return pc.LocalAddr().String(), func() { _ = srv.Shutdown() }, nil
}

type forwardDHCPAdapter struct{ *mockDHCP }

func (a forwardDHCPAdapter) HostByIP(ip netip.Addr) string { return a.mockDHCP.HostByIP(ip) }
func (a forwardDHCPAdapter) IPByHost(host string) netip.Addr {
	return a.mockDHCP.IPByHost(host)
}
func (a forwardDHCPAdapter) Enabled() bool { return a.mockDHCP.Enabled() }

func runDNSForwardScript(ctx context.Context, req dnsForwardReq) (out dnsForwardOut, err error) {
	dir, err := os.MkdirTemp("", "agh-runtime-fwd-")
	if err != nil {
		return out, err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); err == nil {
			err = rmErr
		}
	}()

	stubAddr, stopStub, err := startStubDNSServer(req.StubRecords)
	if err != nil {
		return out, err
	}
	defer stopStub()

	dhcpMock, err := newMockDHCP(req.DHCPLeases)
	if err != nil {
		return out, err
	}

	var initClients []*client.Persistent
	for _, ic := range req.Clients {
		p, pErr := toPersistent(ic)
		if pErr != nil {
			return out, pErr
		}
		initClients = append(initClients, p)
	}
	storage, err := client.NewStorage(ctx, &client.StorageConfig{
		BaseLogger:             discardLogger,
		Logger:                 discardLogger,
		Clock:                  timeutil.SystemClock{},
		DHCP:                   dhcpMock,
		ARPDB:                  arpdb.Empty{},
		InitialClients:         initClients,
		ARPClientsUpdatePeriod: time.Hour,
	})
	if err != nil {
		return out, err
	}
	defer func() { _ = storage.Shutdown(ctx) }()

	dfilter, err := buildDNSFilter(ctx, filepath.Join(dir, "filters"), req.Filtering, storage.ApplyClientFiltering)
	if err != nil {
		return out, err
	}
	defer dfilter.Close()

	qlogRoutes := make(mockRegistrar)
	ignEmpty, _ := aghnet.NewIgnoreEngine(nil, false)
	ql, err := querylog.New(querylog.Config{
		Logger:         discardLogger,
		Ignored:        ignEmpty,
		Anonymizer:     aghnet.NewIPMut(nil),
		ConfigModifier: agh.EmptyConfigModifier{},
		HTTPReg:        qlogRoutes,
		BaseDir:        dir,
		RotationIvl:    24 * time.Hour,
		MemSize:        128,
		Enabled:        true,
		FileEnabled:    true,
	})
	if err != nil {
		return out, err
	}
	_ = ql.Start(ctx)

	statsRoutes := make(mockRegistrar)
	fixedUnit := uint32(500_000)
	stCtx, err := stats.New(stats.Config{
		Logger:            discardLogger,
		UnitID:            func() uint32 { return fixedUnit },
		ConfigModifier:    agh.EmptyConfigModifier{},
		ShouldCountClient: func([]string) bool { return true },
		HTTPReg:           statsRoutes,
		Ignored:           ignEmpty,
		Filename:          filepath.Join(dir, "stats.db"),
		Limit:             24 * time.Hour,
		Enabled:           true,
	})
	if err != nil {
		_ = ql.Shutdown(ctx)
		return out, err
	}
	stCtx.Start()

	var dns64 []netip.Prefix
	for _, s := range req.DNS64Prefixes {
		p, pErr := netip.ParsePrefix(s)
		if pErr != nil {
			_ = stCtx.Close()
			_ = ql.Shutdown(ctx)
			return out, pErr
		}
		dns64 = append(dns64, p)
	}

	var httpsAddrs []netip.AddrPort
	for _, p := range req.HTTPSPorts {
		httpsAddrs = append(httpsAddrs, netip.AddrPortFrom(netip.IPv4Unspecified(), p))
	}

	srv, err := dnsforward.NewServer(dnsforward.DNSCreateParams{
		DNSFilter:   dfilter,
		Stats:       stCtx,
		QueryLog:    ql,
		DHCPServer:  forwardDHCPAdapter{dhcpMock},
		PrivateNets: netutil.SubnetSetFunc(netutil.IsLocallyServed),
		Logger:      discardLogger,
		TLSManager:  aghtls.EmptyManager{},
		LocalDomain: req.LocalDomain,
	})
	if err != nil {
		_ = stCtx.Close()
		_ = ql.Shutdown(ctx)
		return out, err
	}

	udpPort, err := reserveFreeLoopbackPort()
	if err != nil {
		_ = stCtx.Close()
		_ = ql.Shutdown(ctx)
		return out, err
	}

	err = srv.Prepare(ctx, &dnsforward.ServerConfig{
		UDPListenAddrs:  []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1), Port: udpPort}},
		TCPListenAddrs:  []*net.TCPAddr{},
		UpstreamTimeout: 2 * time.Second,
		UseDNS64:        len(dns64) > 0,
		DNS64Prefixes:   dns64,
		ServePlainDNS:   true,
		TLSConf: &dnsforward.TLSConfig{
			ServerName:       req.ServerName,
			HTTPSListenAddrs: httpsAddrs,
		},
		Config: dnsforward.Config{
			ClientsContainer:  storage,
			AllowedClients:    req.AllowedClients,
			DisallowedClients: req.DisallowedClients,
			BlockedHosts:      req.BlockedHosts,
			BogusNXDomain:     req.BogusNXDomain,
			AAAADisabled:      req.AAAADisabled,
			RefuseAny:         req.RefuseAny,
			HandleDDR:         req.HandleDDR,
			UpstreamMode:      proxy.UpstreamModeLoadBalance,
			UpstreamDNS:       []string{stubAddr},
			EDNSClientSubnet:  &dnsforward.EDNSClientSubnet{Enabled: false},
		},
	})
	if err != nil {
		_ = stCtx.Close()
		_ = ql.Shutdown(ctx)
		return out, err
	}
	if err = srv.Start(ctx); err != nil {
		_ = stCtx.Close()
		_ = ql.Shutdown(ctx)
		return out, err
	}
	defer func() {
		_ = srv.Stop(ctx)
		srv.Close(ctx)
	}()

	logCtx := slogutil.ContextWithLogger(ctx, discardLogger)
	udpAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(udpPort))
	for _, q := range req.Queries {
		out.Steps = append(out.Steps, runForwardQuery(logCtx, srv, udpAddr, q))
	}

	_ = ql.Shutdown(ctx)
	_ = stCtx.Close()

	if b, rErr := os.ReadFile(filepath.Join(dir, "querylog.json")); rErr == nil {
		out.QueryLogRaw = string(b)
	}
	return out, nil
}

func reserveFreeLoopbackPort() (int, error) {
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()
	return port, nil
}

func runForwardQuery(ctx context.Context, srv *dnsforward.Server, udpAddr string, q dnsForwardQuery) dnsForwardStepOut {
	qt := q.QType
	if qt == 0 {
		qt = dns.TypeA
	}
	qc := q.QClass
	if qc == 0 {
		qc = dns.ClassINET
	}
	msg := makeMsg(q.Host, qt, qc)
	msg.Id = 42

	if q.ViaUDP {
		c := &dns.Client{Net: "udp", Timeout: 2 * time.Second}
		resp, _, err := c.ExchangeContext(ctx, msg, udpAddr)
		if err != nil {
			return dnsForwardStepOut{Error: err.Error()}
		}
		step := dnsForwardStepOut{RCode: resp.Rcode}
		for _, rr := range resp.Answer {
			step.Answers = append(step.Answers, rr.String())
		}
		if raw, pErr := resp.Pack(); pErr == nil {
			step.RawPacket = raw
		}
		return step
	}

	rAddr := "127.0.0.1:50000"
	if q.RemoteAddr != "" {
		rAddr = q.RemoteAddr
	}
	ap, err := netip.ParseAddrPort(rAddr)
	if err != nil {
		return dnsForwardStepOut{Error: err.Error()}
	}
	blocked, rule := srv.IsBlockedClient(ap.Addr(), q.ClientID)
	if blocked {
		return dnsForwardStepOut{BlockedClient: true, BlockedRule: rule}
	}

	var privPref netip.Prefix
	if q.PrivateRDNS != "" {
		if privPref, err = netip.ParsePrefix(q.PrivateRDNS); err != nil {
			return dnsForwardStepOut{Error: err.Error()}
		}
	}
	pctx := &proxy.DNSContext{
		Proto:                proxy.ProtoUDP,
		Req:                  msg,
		Addr:                 ap,
		IsPrivateClient:      q.Private,
		RequestedPrivateRDNS: privPref,
	}
	if err = srv.ServeDNS(ctx, nil, pctx); err != nil {
		return dnsForwardStepOut{Error: err.Error()}
	}
	step := dnsForwardStepOut{}
	if pctx.Res != nil {
		step.RCode = pctx.Res.Rcode
		for _, rr := range pctx.Res.Answer {
			step.Answers = append(step.Answers, rr.String())
		}
		if raw, pErr := pctx.Res.Pack(); pErr == nil {
			step.RawPacket = raw
		}
	}
	return step
}
