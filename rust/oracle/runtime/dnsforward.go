package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/arpdb"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dnsforward"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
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
	// Drop makes the stub stay silent, so that the upstream exchange fails.
	Drop bool `json:"drop,omitempty"`
	// AD sets the AD bit of the answer.
	AD bool `json:"ad,omitempty"`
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
	// Proto is udp (default), tcp, tls, https, or dnscrypt.  Only tls and https
	// carry a ClientID.
	Proto string `json:"proto,omitempty"`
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

	Cache       bool   `json:"cache,omitempty"`
	DNSSEC      bool   `json:"dnssec,omitempty"`
	ECS         bool   `json:"ecs,omitempty"`
	ECSCustomIP string `json:"ecs_custom_ip,omitempty"`
	// Fallback adds a second stub with these records as the fallback server.
	Fallback []stubRecordIn `json:"fallback_records,omitempty"`
	// Custom adds a stub with these records for the clients whose upstreams
	// name it "custom-stub".
	Custom            []stubRecordIn `json:"custom_records,omitempty"`
	UpstreamTimeoutMS int            `json:"upstream_timeout_ms,omitempty"`
}

type dnsForwardStepOut struct {
	BlockedClient bool   `json:"blocked_client"`
	BlockedRule   string `json:"blocked_rule,omitempty"`
	// Dropped means no response: Go drops denied UDP and DNSCrypt requests.
	Dropped bool   `json:"dropped,omitempty"`
	Error   string `json:"error,omitempty"`
	// RCode is nil when there is no response.
	RCode     *int     `json:"rcode,omitempty"`
	Answers   []string `json:"answers"`
	CNAMEs    []string `json:"cnames,omitempty"`
	RawPacket []byte   `json:"raw_packet,omitempty"`
	// Reason and Result are taken from the query log entry, so they are absent
	// for requests that never reach it.
	Reason string            `json:"reason,omitempty"`
	Result *filtering.Result `json:"result,omitempty"`
	// Trace lists the messages the request's context logger received.  It is
	// absent with via_udp, where the proxy owns that logger.
	Trace []string `json:"trace,omitempty"`
}

// setResponse copies resp, which may be nil, into the step.
func (s *dnsForwardStepOut) setResponse(resp *dns.Msg) {
	if resp == nil {
		return
	}

	rcode := resp.Rcode
	s.RCode = &rcode
	for _, rr := range resp.Answer {
		s.Answers = append(s.Answers, rr.String())
		if c, ok := rr.(*dns.CNAME); ok {
			s.CNAMEs = append(s.CNAMEs, c.Target)
		}
	}
	if raw, err := resp.Pack(); err == nil {
		s.RawPacket = raw
	}
}

type dnsForwardOut struct {
	Steps       []dnsForwardStepOut `json:"steps"`
	QueryLogRaw string              `json:"querylog_json,omitempty"`
	Stats       *stats.StatsResp    `json:"stats,omitempty"`
}

// recordingQueryLog keeps the last entry added to the real query log.
type recordingQueryLog struct {
	querylog.QueryLog

	mu   sync.Mutex
	last *querylog.AddParams
}

func (q *recordingQueryLog) Add(p *querylog.AddParams) {
	q.mu.Lock()
	q.last = p
	q.mu.Unlock()

	q.QueryLog.Add(p)
}

func (q *recordingQueryLog) take() (p *querylog.AddParams) {
	q.mu.Lock()
	defer q.mu.Unlock()

	p, q.last = q.last, nil

	return p
}

// traceHandler records log messages without their attributes.
type traceHandler struct{ msgs *[]string }

func (traceHandler) Enabled(context.Context, slog.Level) bool { return true }
func (h traceHandler) Handle(_ context.Context, r slog.Record) error {
	*h.msgs = append(*h.msgs, r.Message)

	return nil
}
func (h traceHandler) WithAttrs([]slog.Attr) slog.Handler { return h }
func (h traceHandler) WithGroup(string) slog.Handler      { return h }

// fakeTLSConn provides the server name of a DNS-over-TLS connection.
type fakeTLSConn struct {
	net.Conn

	serverName string
}

func (c fakeTLSConn) ConnectionState() tls.ConnectionState {
	return tls.ConnectionState{ServerName: c.serverName}
}

var (
	loopbackPortRe = regexp.MustCompile(`127\.0\.0\.1:\d+`)
	elapsedRe      = regexp.MustCompile(`"Elapsed":\d+`)
)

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
			if rec.Drop {
				return
			}
			if !ok {
				resp.Rcode = dns.RcodeNameError
				_ = w.WriteMsg(resp)
				return
			}
			resp.AuthenticatedData = rec.AD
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

	// extraStubs are the addresses of the optional stubs by their names.
	extraStubs := map[string]string{}
	var fallbackDNS []string
	for name, records := range map[string][]stubRecordIn{
		"fallback-stub": req.Fallback,
		"custom-stub":   req.Custom,
	} {
		if records == nil {
			continue
		}
		addr, stop, sErr := startStubDNSServer(records)
		if sErr != nil {
			return out, sErr
		}
		defer stop()

		extraStubs[name] = addr
	}
	if addr, ok := extraStubs["fallback-stub"]; ok {
		fallbackDNS = []string{addr}
	}

	dhcpMock, err := newMockDHCP(req.DHCPLeases)
	if err != nil {
		return out, err
	}

	nextUID := fixedUIDs()

	var initClients []*client.Persistent
	for _, ic := range req.Clients {
		ic.Upstreams = slices.Clone(ic.Upstreams)
		for i, u := range ic.Upstreams {
			if addr, ok := extraStubs[u]; ok {
				ic.Upstreams[i] = addr
			}
		}
		p, pErr := toPersistent(ic, nextUID)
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

	start := time.Now()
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
	rec := &recordingQueryLog{QueryLog: ql}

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
		QueryLog:    rec,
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

	timeout := 2 * time.Second
	if req.UpstreamTimeoutMS > 0 {
		timeout = time.Duration(req.UpstreamTimeoutMS) * time.Millisecond
	}

	ecs := &dnsforward.EDNSClientSubnet{Enabled: req.ECS}
	if req.ECSCustomIP != "" {
		ecs.UseCustom = true
		if ecs.CustomIP, err = netip.ParseAddr(req.ECSCustomIP); err != nil {
			_ = stCtx.Close()
			_ = ql.Shutdown(ctx)
			return out, err
		}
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
		UpstreamTimeout: timeout,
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
			FallbackDNS:       fallbackDNS,
			EDNSClientSubnet:  ecs,
			EnableDNSSEC:      req.DNSSEC,
			CacheEnabled:      req.Cache,
			CacheSize:         4 * 1024 * 1024,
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

	udpAddr := net.JoinHostPort("127.0.0.1", strconv.Itoa(udpPort))
	for _, q := range req.Queries {
		step := runForwardQuery(ctx, srv, udpAddr, req.ServerName, q)
		if p := rec.take(); p != nil {
			// The pipeline passes a non-nil result for every logged request.
			step.Result = p.Result
			step.Reason = p.Result.Reason.String()
		}
		out.Steps = append(out.Steps, step)
	}

	h := statsRoutes[httpRouteKey{method: http.MethodGet, path: "/control/stats"}]
	resp := httptest.NewRecorder()
	h(resp, httptest.NewRequest(http.MethodGet, "/control/stats", nil))
	out.Stats = &stats.StatsResp{}
	if err = json.Unmarshal(resp.Body.Bytes(), out.Stats); err != nil {
		return out, fmt.Errorf("decoding stats: %w", err)
	}
	names := map[string]string{stubAddr: "stub-upstream"}
	for name, addr := range extraStubs {
		names[addr] = name
	}
	normalizeForwardStats(out.Stats, names)

	_ = ql.Shutdown(ctx)
	_ = stCtx.Close()

	// The query log rotates on its start in the background, so all entries may
	// be in the rotated file.  The current file is read first: a rotation in
	// between cannot lose them that way.
	b, rErr := os.ReadFile(filepath.Join(dir, "querylog.json"))
	if rErr != nil {
		b, rErr = os.ReadFile(filepath.Join(dir, "querylog.json.1"))
	}
	if rErr == nil && len(b) > 0 {
		for addr, name := range names {
			b = bytes.ReplaceAll(b, []byte(addr), []byte(name))
		}
		b = elapsedRe.ReplaceAll(b, []byte(`"Elapsed":0`))
		normalizeTimes(start, &b)
		out.QueryLogRaw = string(b)
	}

	return out, nil
}

// normalizeForwardStats removes the measured durations and the stubs'
// ephemeral ports from resp.
func normalizeForwardStats(resp *stats.StatsResp, names map[string]string) {
	resp.AvgProcessingTime = 0
	for _, m := range resp.TopUpstreamsResponses {
		for addr, name := range names {
			if v, ok := m[addr]; ok {
				delete(m, addr)
				m[name] = v
			}
		}
	}
	for _, m := range resp.TopUpstreamsAvgTime {
		for addr, name := range names {
			if _, ok := m[addr]; ok {
				delete(m, addr)
				m[name] = 0
			}
		}
	}
	sortStatsTops(resp)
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

func runForwardQuery(
	ctx context.Context,
	srv *dnsforward.Server,
	udpAddr string,
	serverName string,
	q dnsForwardQuery,
) (step dnsForwardStepOut) {
	qt := q.QType
	if qt == 0 {
		qt = dns.TypeA
	}
	qc := q.QClass
	if qc == 0 {
		qc = dns.ClassINET
	}
	msg := makeMsg(q.Host, qt, qc)

	if q.ViaUDP {
		if q.Proto != "" || q.ClientID != "" || q.RemoteAddr != "" {
			return dnsForwardStepOut{Error: "via_udp takes no proto, client_id, or remote_addr"}
		}

		// Longer than the upstream timeout, so that only a drop times out.
		c := &dns.Client{Net: "udp", Timeout: 6 * time.Second}
		resp, _, err := c.ExchangeContext(ctx, msg, udpAddr)
		var netErr net.Error
		if errors.As(err, &netErr) && netErr.Timeout() {
			return dnsForwardStepOut{Dropped: true}
		} else if err != nil {
			return dnsForwardStepOut{Error: loopbackPortRe.ReplaceAllString(err.Error(), "127.0.0.1:PORT")}
		}
		step.setResponse(resp)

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

	switch q.Proto {
	case "", "udp":
	case "tcp":
		pctx.Proto = proxy.ProtoTCP
	case "dnscrypt":
		pctx.Proto = proxy.ProtoDNSCrypt
	case "tls":
		pctx.Proto = proxy.ProtoTLS
		sni := serverName
		if q.ClientID != "" {
			sni = q.ClientID + "." + serverName
		}
		pctx.Conn = fakeTLSConn{serverName: sni}
	case "https":
		pctx.Proto = proxy.ProtoHTTPS
		pctx.HTTPRequest = &http.Request{Pattern: "/dns-query"}
		if q.ClientID != "" {
			pctx.HTTPRequest.Pattern = "/dns-query/{ClientID}"
			pctx.HTTPRequest.SetPathValue("ClientID", q.ClientID)
		}
	default:
		return dnsForwardStepOut{Error: fmt.Sprintf("unsupported proto %q", q.Proto)}
	}

	clientID := ""
	if pctx.Proto == proxy.ProtoTLS || pctx.Proto == proxy.ProtoHTTPS {
		clientID = strings.ToLower(q.ClientID)
	} else if q.ClientID != "" {
		return dnsForwardStepOut{Error: "client_id requires proto tls or https"}
	}
	if blocked, rule := srv.IsBlockedClient(ap.Addr(), clientID); blocked {
		step.BlockedClient, step.BlockedRule = true, rule
	}

	var trace []string
	logCtx := slogutil.ContextWithLogger(ctx, slog.New(traceHandler{msgs: &trace}))

	// Wrap applies the access settings and extracts the ClientID, as in the
	// proxy's handler chain.
	err = srv.Wrap(srv).ServeDNS(logCtx, nil, pctx)
	step.Trace = trace
	if errors.Is(err, proxy.ErrDrop) {
		step.Dropped = true

		return step
	} else if err != nil {
		step.Error = loopbackPortRe.ReplaceAllString(err.Error(), "127.0.0.1:PORT")
	}
	step.setResponse(pctx.Res)

	return step
}
