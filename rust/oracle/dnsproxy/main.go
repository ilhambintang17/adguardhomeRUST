// Command dnsproxy is a JSONL oracle for plain DNS proxy behavior on loopback.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/ratelimit"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/c2h5oh/datasize"
	"github.com/miekg/dns"
)

type query struct {
	Network string `json:"network"`
	Wire    string `json:"wire"`
}

type script struct {
	Queries        []query  `json:"queries"`
	Mode           string   `json:"mode"`
	Address        string   `json:"address"`
	Bootstrap      []string `json:"bootstrap,omitempty"`
	TimeoutMillis  int      `json:"timeout_millis,omitempty"`
	Wire           string   `json:"wire,omitempty"`
	CacheSize      uint64   `json:"cache_size"`
	MinTTL         uint32   `json:"min_ttl"`
	MaxTTL         uint32   `json:"max_ttl"`
	RefuseAny      bool     `json:"refuse_any"`
	DNS64          bool     `json:"dns64"`
	UseTCPUpstream bool     `json:"use_tcp_upstream"`
	RateLimit      uint     `json:"rate_limit"`
	Allowlisted    bool     `json:"allowlisted"`
	ECS            bool     `json:"ecs"`
	DNSSEC         bool     `json:"dnssec"`
	UpstreamCase   string   `json:"upstream_case"`
	Concurrent     bool     `json:"concurrent"`
	// Messages selects a message constructor that marks its answers.
	Messages bool        `json:"messages"`
	Remote   string      `json:"remote,omitempty"`
	Headers  [][2]string `json:"headers,omitempty"`
	Trusted  []string    `json:"trusted,omitempty"`
}

type result struct {
	Replies  []string `json:"replies"`
	UDP      uint64   `json:"udp"`
	TCP      uint64   `json:"tcp"`
	OtherUDP uint64   `json:"other_udp"`
	OtherTCP uint64   `json:"other_tcp"`
	Address  string   `json:"address,omitempty"`
	Stats    []string `json:"stats,omitempty"`
}

// marked is the default constructor with the AA bit set, to show where the
// proxy uses it.
type marked struct{ dnsmsg }

type dnsmsg = proxy.MessageConstructor

func mark(resp *dns.Msg) *dns.Msg {
	resp.Authoritative = true
	return resp
}

func plain(req *dns.Msg, code int) *dns.Msg {
	resp := new(dns.Msg).SetRcode(req, code)
	resp.RecursionAvailable = true
	return mark(resp)
}

func (marked) NewMsgNXDOMAIN(req *dns.Msg) *dns.Msg { return plain(req, dns.RcodeNameError) }
func (marked) NewMsgSERVFAIL(req *dns.Msg) *dns.Msg { return plain(req, dns.RcodeServerFailure) }
func (marked) NewMsgFORMERR(req *dns.Msg) *dns.Msg  { return plain(req, dns.RcodeFormatError) }
func (marked) NewMsgNOTIMPLEMENTED(req *dns.Msg) *dns.Msg {
	return plain(req, dns.RcodeNotImplemented)
}

// recorder notes the query statistics of each request by its ID.
type recorder struct {
	mu    sync.Mutex
	main  string
	lines map[uint16]string
}

func (r *recorder) wrap(next proxy.Handler) proxy.Handler {
	return proxy.HandlerFunc(func(ctx context.Context, p *proxy.Proxy, d *proxy.DNSContext) error {
		err := next.ServeDNS(ctx, p, d)
		qs := d.QueryStatistics()
		if qs == nil {
			return err
		}
		tag := func(addr string) string {
			if strings.Contains(addr, r.main) {
				return "main"
			}
			return "other"
		}
		list := func(stats []*proxy.UpstreamStatistics) (s string) {
			for _, u := range stats {
				s += fmt.Sprintf("%s,%t,%t;", tag(u.Address), u.Error != nil, u.IsCached)
			}
			return s
		}
		used := "-"
		if d.Upstream != nil {
			used = tag(d.Upstream.Address())
		}
		r.mu.Lock()
		defer r.mu.Unlock()
		r.lines[d.Req.Id] = "m=" + list(qs.Main()) + " f=" + list(qs.Fallback()) + " u=" + used
		return err
	})
}

// realIP returns the client address dnsproxy gives a DoH request.
func realIP(s script) (res result, err error) {
	trusted := netutil.SliceSubnetSet{}
	for _, text := range s.Trusted {
		prefix, parseErr := netip.ParsePrefix(text)
		if parseErr != nil {
			return res, parseErr
		}
		trusted = append(trusted, prefix)
	}
	log := slog.New(slog.DiscardHandler)
	u, err := upstream.AddressToUpstream("127.0.0.1:9", &upstream.Options{Logger: log})
	if err != nil {
		return res, err
	}
	p, err := proxy.New(&proxy.Config{
		Logger:         log,
		UpstreamConfig: &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{u}},
		TrustedProxies: trusted,
		HTTPConfig:     &proxy.HTTPConfig{InsecureEnabled: true},
		RequestHandler: proxy.HandlerFunc(func(_ context.Context, _ *proxy.Proxy, d *proxy.DNSContext) error {
			res.Address = d.Addr.String()
			return proxy.ErrDrop
		}),
	})
	if err != nil {
		return res, err
	}
	// A query for example.test. A, as unpadded base64url.
	const query = "AAABAAABAAAAAAAAB2V4YW1wbGUEdGVzdAAAAQAB"
	req := httptest.NewRequest(http.MethodGet, "/dns-query?dns="+query, nil)
	req.RemoteAddr = s.Remote
	for _, h := range s.Headers {
		req.Header.Add(h[0], h[1])
	}
	p.ServeHTTP(httptest.NewRecorder(), req)
	return res, nil
}

type delayedBootstrapResolver struct {
	delay   time.Duration
	address netip.Addr
}

func (r delayedBootstrapResolver) LookupNetIP(
	ctx context.Context,
	_ string,
	_ string,
) ([]netip.Addr, error) {
	timer := time.NewTimer(r.delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-timer.C:
		return []netip.Addr{r.address}, nil
	}
}

// bootstrapTimeout checks that upstream exchanges bound a delayed bootstrap
// resolver stub.  It uses no external or host DNS.
func bootstrapTimeout(timeoutMillis int) (res result, err error) {
	timeout := time.Duration(timeoutMillis) * time.Millisecond
	if timeout <= 0 {
		timeout = 100 * time.Millisecond
	}

	logger := slog.New(slog.DiscardHandler)
	u, err := upstream.AddressToUpstream("tls://bootstrap-timeout.invalid", &upstream.Options{
		Logger: logger,
		Bootstrap: delayedBootstrapResolver{
			delay:   2 * timeout,
			address: netip.MustParseAddr("127.0.0.1"),
		},
		Timeout: timeout,
	})
	if err != nil {
		return res, err
	}
	defer func() { err = errors.Join(err, u.Close()) }()

	const count = 10
	res.Replies = make([]string, count)
	var wg sync.WaitGroup
	var mu sync.Mutex
	var firstErr error
	for i := range count {
		wg.Add(1)
		go func(index int) {
			defer wg.Done()
			request := new(dns.Msg).SetQuestion(
				dns.Fqdn(fmt.Sprintf("timeout-%d.example.test", index)),
				dns.TypeA,
			)
			ctx, cancel := context.WithTimeout(context.Background(), 10*timeout)
			defer cancel()
			started := time.Now()
			_, exchangeErr := u.Exchange(ctx, request)
			elapsed := time.Since(started)
			if exchangeErr == nil {
				mu.Lock()
				firstErr = errors.Join(firstErr, fmt.Errorf("bootstrap exchange %d unexpectedly succeeded", index))
				mu.Unlock()
				return
			}
			if elapsed > 3*timeout {
				mu.Lock()
				firstErr = errors.Join(firstErr, fmt.Errorf(
					"bootstrap exchange %d took %s for a %s timeout",
					index,
					elapsed,
					timeout,
				))
				mu.Unlock()
				return
			}
			res.Replies[index] = "timeout"
		}(i)
	}
	wg.Wait()

	return res, firstErr
}

type upstreamBehavior struct {
	delay       time.Duration
	fail        bool
	unspecified bool
	octet       byte
}

func upstreamReply(req *dns.Msg, network string, behavior upstreamBehavior) *dns.Msg {
	resp := new(dns.Msg).SetReply(req)
	resp.RecursionAvailable = true
	resp.Authoritative = true
	resp.AuthenticatedData = true
	q := req.Question[0]
	if strings.HasPrefix(q.Name, "truncated.") && network == "udp" {
		resp.Truncated = true
		return resp
	}
	if strings.HasPrefix(q.Name, "nxdomain.") {
		resp.Rcode = dns.RcodeNameError
		resp.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 120},
			Ns:  "ns.example.", Mbox: "admin.example.", Serial: 1, Refresh: 60,
			Retry: 60, Expire: 60, Minttl: 80,
		}}
		return resp
	}
	if q.Qtype == dns.TypePTR {
		target := "global.example.test."
		if behavior.octet == 2 {
			target = "local.example.test."
		}
		resp.Answer = []dns.RR{&dns.PTR{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypePTR, Class: dns.ClassINET, Ttl: 120},
			Ptr: target,
		}}
		return resp
	}
	if strings.HasPrefix(q.Name, "soa.") && q.Qtype == dns.TypeAAAA {
		resp.Ns = []dns.RR{&dns.SOA{
			Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeSOA, Class: dns.ClassINET, Ttl: 50},
			Ns:  "ns.example.test.", Mbox: "admin.example.test.", Serial: 1,
			Refresh: 60, Retry: 60, Expire: 60, Minttl: 50,
		}}
		return resp
	}
	if strings.HasPrefix(q.Name, "cname.") {
		const target = "terminal.example.test."
		resp.Answer = append(resp.Answer, &dns.CNAME{
			Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 3600},
			Target: target,
		})
		if q.Qtype == dns.TypeA {
			resp.Answer = append(resp.Answer, &dns.A{
				Hdr: dns.RR_Header{Name: target, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 3600},
				A:   net.IPv4(192, 0, 2, 1),
			})
		}
		return resp
	}
	if strings.HasPrefix(q.Name, "filtered.") {
		if q.Qtype == dns.TypeAAAA {
			resp.Answer = []dns.RR{
				&dns.AAAA{
					Hdr:  dns.RR_Header{Name: q.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 120},
					AAAA: net.ParseIP("64:ff9b::506:708"),
				},
				&dns.CNAME{
					Hdr:    dns.RR_Header{Name: q.Name, Rrtype: dns.TypeCNAME, Class: dns.ClassINET, Ttl: 120},
					Target: "another.example.test.",
				},
			}
		}
		return resp
	}
	if q.Qtype != dns.TypeA {
		return resp
	}
	h := dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120}
	ip := net.IPv4(192, 0, 2, behavior.octet)
	if behavior.unspecified {
		ip = net.IPv4zero
	}
	resp.Answer = append(resp.Answer, &dns.A{Hdr: h, A: ip})
	if strings.HasPrefix(q.Name, "large.") {
		for i := 2; i <= 50; i++ {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: h, A: net.IPv4(192, 0, 2, byte(i))})
		}
	}
	if opt := req.IsEdns0(); opt != nil {
		resp.SetEdns0(opt.UDPSize(), opt.Do())
		if strings.HasPrefix(q.Name, "ecs.") {
			for _, option := range opt.Option {
				if subnet, isSubnet := option.(*dns.EDNS0_SUBNET); isSubnet {
					echoed := *subnet
					echoed.SourceScope = 16
					resp.IsEdns0().Option = append(resp.IsEdns0().Option, &echoed)
				}
			}
		}
	}
	resp.Compress = true
	return resp
}

func startUpstream(behavior upstreamBehavior) (addr string, udpCount, tcpCount *atomic.Uint64, cleanup func(), err error) {
	var tcp net.Listener
	var udp net.PacketConn
	for range 32 {
		// Reserve a free UDP port first, then bind TCP to the same port.  A
		// TCP-first ephemeral port can collide with an unrelated UDP socket
		// still closing after the previous differential script.
		udp, err = net.ListenPacket("udp4", "127.0.0.1:0")
		if err != nil {
			return "", nil, nil, nil, err
		}
		addr = udp.LocalAddr().String()
		tcp, err = net.Listen("tcp4", addr)
		if err == nil {
			break
		}
		_ = udp.Close()
		udp = nil
		if !errors.Is(err, syscall.EADDRINUSE) {
			return "", nil, nil, nil, err
		}
	}
	if tcp == nil || udp == nil {
		return "", nil, nil, nil, fmt.Errorf("reserving localhost UDP/TCP port: %w", err)
	}
	serve := func(srv *dns.Server, network string, count *atomic.Uint64) {
		started := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(started) }
		srv.Handler = dns.HandlerFunc(func(w dns.ResponseWriter, req *dns.Msg) {
			count.Add(1)
			if behavior.fail {
				_ = w.Close()
				return
			}
			time.Sleep(behavior.delay)
			if len(req.Question) == 1 {
				_ = w.WriteMsg(upstreamReply(req, network, behavior))
			}
		})
		go func() { _ = srv.ActivateAndServe() }()
		<-started
	}
	udpServer := &dns.Server{PacketConn: udp}
	tcpServer := &dns.Server{Listener: tcp}
	udpCount, tcpCount = new(atomic.Uint64), new(atomic.Uint64)
	serve(udpServer, "udp", udpCount)
	serve(tcpServer, "tcp", tcpCount)
	cleanup = func() {
		_ = udpServer.Shutdown()
		_ = tcpServer.Shutdown()
	}
	return addr, udpCount, tcpCount, cleanup, nil
}

func exchange(ctx context.Context, addr string, q query) (reply string, err error) {
	req, err := hex.DecodeString(q.Wire)
	if err != nil {
		return "", err
	}
	if q.Network != "udp" && q.Network != "tcp" {
		return "", fmt.Errorf("unknown transport %q", q.Network)
	}
	conn, err := (&net.Dialer{}).DialContext(ctx, q.Network, addr)
	if err != nil {
		return "", err
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(250 * time.Millisecond))
	if q.Network == "tcp" {
		req = append([]byte{byte(len(req) >> 8), byte(len(req))}, req...)
	}
	if _, err = conn.Write(req); err != nil {
		return "", err
	}
	response := make([]byte, dns.MaxMsgSize)
	var n int
	if q.Network == "tcp" {
		if _, err = io.ReadFull(conn, response[:2]); err != nil {
			return "", err
		}
		size := int(response[0])<<8 | int(response[1])
		n, err = io.ReadFull(conn, response[:size])
	} else {
		n, err = conn.Read(response)
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return "timeout", nil
		}
	}
	if err != nil {
		return "", err
	}
	return hex.EncodeToString(response[:n]), nil
}

// exchangeUpstream sends one query through an encrypted upstream to a stub on
// loopback, so that the error texts can be compared.
func exchangeUpstream(s script) (res result, err error) {
	opts := &upstream.Options{
		Logger:             slog.New(slog.DiscardHandler),
		Bootstrap:          upstream.StaticResolver{netip.MustParseAddr("127.0.0.1")},
		InsecureSkipVerify: true,
		Timeout:            2 * time.Second,
	}
	if strings.HasPrefix(s.Address, "https://") {
		opts.HTTPVersions = []upstream.HTTPVersion{upstream.HTTPVersion2, upstream.HTTPVersion11}
	}
	u, err := upstream.AddressToUpstream(s.Address, opts)
	if err != nil {
		return res, err
	}
	defer func() { _ = u.Close() }()

	wire, err := hex.DecodeString(s.Wire)
	if err != nil {
		return res, err
	}
	request := new(dns.Msg)
	if err = request.Unpack(wire); err != nil {
		return res, err
	}
	response, err := u.Exchange(context.Background(), request)
	if err != nil {
		return res, err
	}
	packed, err := response.Pack()
	if err != nil {
		return res, err
	}

	return result{Replies: []string{hex.EncodeToString(packed)}}, nil
}

func runScript(s script) (res result, err error) {
	if s.Mode == "realip" {
		return realIP(s)
	}
	if s.Mode == "bootstrap_timeout" {
		return bootstrapTimeout(s.TimeoutMillis)
	}
	if s.Mode == "exchange" {
		return exchangeUpstream(s)
	}
	if s.Mode == "address" {
		log := slog.New(slog.DiscardHandler)
		u, parseErr := upstream.AddressToUpstream(s.Address, &upstream.Options{Logger: log})
		if parseErr != nil {
			return res, parseErr
		}
		return result{Address: u.Address()}, nil
	}
	if s.Mode == "bootstrap" {
		ips := make(upstream.StaticResolver, 0, len(s.Bootstrap))
		for _, text := range s.Bootstrap {
			ip, parseErr := netip.ParseAddr(text)
			if parseErr != nil {
				return res, fmt.Errorf("parsing bootstrap ip %q: %w", text, parseErr)
			}
			ips = append(ips, ip)
		}

		log := slog.New(slog.DiscardHandler)
		u, parseErr := upstream.AddressToUpstream(s.Address, &upstream.Options{
			Logger:    log,
			Bootstrap: ips,
			Timeout:   time.Second,
		})
		if parseErr != nil {
			return res, parseErr
		}
		defer func() { err = errors.Join(err, u.Close()) }()

		wire, decodeErr := hex.DecodeString(s.Wire)
		if decodeErr != nil {
			return res, fmt.Errorf("decoding bootstrap query: %w", decodeErr)
		}
		request := new(dns.Msg)
		if unpackErr := request.Unpack(wire); unpackErr != nil {
			return res, fmt.Errorf("unpacking bootstrap query: %w", unpackErr)
		}
		ctx, cancel := context.WithTimeout(context.Background(), time.Second)
		defer cancel()
		response, exchangeErr := u.Exchange(ctx, request)
		if exchangeErr != nil {
			return res, exchangeErr
		}
		responseWire, packErr := response.Pack()
		if packErr != nil {
			return res, fmt.Errorf("packing bootstrap response: %w", packErr)
		}
		return result{Replies: []string{hex.EncodeToString(responseWire)}}, nil
	}

	mainBehavior := upstreamBehavior{octet: 1}
	otherBehavior := upstreamBehavior{octet: 2}
	switch s.UpstreamCase {
	case "parallel", "pending":
		mainBehavior.delay = 100 * time.Millisecond
	case "fastest":
		mainBehavior.unspecified = true
		otherBehavior.delay = 30 * time.Millisecond
	case "fallback":
		mainBehavior.fail = true
	case "fallback-fail":
		mainBehavior.fail, otherBehavior.fail = true, true
	}
	addr, udpCount, tcpCount, stop, err := startUpstream(mainBehavior)
	if err != nil {
		return res, err
	}
	defer stop()

	log := slog.New(slog.DiscardHandler)
	if s.UseTCPUpstream || mainBehavior.fail {
		addr = "tcp://" + addr
	}
	u, err := upstream.AddressToUpstream(addr, &upstream.Options{Timeout: 300 * time.Millisecond, Logger: log})
	if err != nil {
		return res, err
	}
	mode := proxy.UpstreamModeLoadBalance
	if s.Mode != "" {
		if err = mode.UnmarshalText([]byte(s.Mode)); err != nil {
			return res, err
		}
	}
	conf := &proxy.Config{
		Logger:                 log,
		UDPListenAddr:          []*net.UDPAddr{{IP: net.IPv4(127, 0, 0, 1)}},
		TCPListenAddr:          []*net.TCPAddr{{IP: net.IPv4(127, 0, 0, 1)}},
		UpstreamConfig:         &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{u}},
		UpstreamMode:           mode,
		CacheEnabled:           s.CacheSize > 0,
		CacheSizeBytes:         datasize.ByteSize(s.CacheSize),
		CacheMinTTL:            s.MinTTL,
		CacheMaxTTL:            s.MaxTTL,
		RefuseAny:              s.RefuseAny,
		EnableEDNSClientSubnet: s.ECS,
		DNSSECEnabled:          s.DNSSEC,
		UseDNS64:               s.DNS64,
	}
	var otherUDP, otherTCP *atomic.Uint64
	switch s.UpstreamCase {
	case "parallel", "fastest", "fallback", "fallback-fail", "routes", "dns64-ptr":
		otherAddr, udpCounter, tcpCounter, stopOther, startErr := startUpstream(otherBehavior)
		if startErr != nil {
			return res, startErr
		}
		defer stopOther()
		otherUDP, otherTCP = udpCounter, tcpCounter
		if otherBehavior.fail {
			otherAddr = "tcp://" + otherAddr
		}
		otherUpstream, uErr := upstream.AddressToUpstream(otherAddr, &upstream.Options{
			Timeout: 300 * time.Millisecond,
			Logger:  log,
		})
		if uErr != nil {
			return res, uErr
		}
		switch s.UpstreamCase {
		case "parallel":
			conf.UpstreamMode = proxy.UpstreamModeParallel
			conf.UpstreamConfig.Upstreams = append(conf.UpstreamConfig.Upstreams, otherUpstream)
		case "fastest":
			conf.UpstreamMode = proxy.UpstreamModeFastestAddr
			conf.UpstreamConfig.Upstreams = append(conf.UpstreamConfig.Upstreams, otherUpstream)
		case "fallback", "fallback-fail":
			conf.Fallbacks = &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{otherUpstream}}
		case "routes":
			conf.UpstreamConfig, err = proxy.ParseUpstreamsConfig(
				[]string{addr, "[/*.example.test/]" + otherAddr, "[/excepted.example.test/]#"},
				&upstream.Options{Timeout: 300 * time.Millisecond, Logger: log},
			)
			if err != nil {
				return res, err
			}
		case "dns64-ptr":
			conf.PrivateRDNSUpstreamConfig = &proxy.UpstreamConfig{
				Upstreams: []upstream.Upstream{otherUpstream},
			}
			conf.PrivateSubnets = netutil.SubnetSetFunc(netip.Addr.IsLoopback)
			conf.TrustedProxies = netutil.SubnetSetFunc(netip.Addr.IsLoopback)
			conf.UsePrivateRDNS = true
		}
	case "pending":
		conf.PendingRequests = &proxy.PendingRequestsConfig{Enabled: true}
	}
	if s.Messages {
		conf.MessageConstructor = marked{}
	}
	rec := &recorder{main: strings.TrimPrefix(addr, "tcp://"), lines: map[uint16]string{}}
	var handler proxy.Handler = proxy.DefaultHandler{}
	if s.RateLimit > 0 {
		config := &ratelimit.Config{Logger: log, Ratelimit: s.RateLimit, SubnetLenIPv4: 24, SubnetLenIPv6: 56}
		if s.Allowlisted {
			config.AllowlistAddrs = netutil.SliceSubnetSet{netip.MustParsePrefix("127.0.0.1/32")}
		}
		handler = ratelimit.NewMiddleware(config).Wrap(handler)
	}
	conf.RequestHandler = rec.wrap(handler)
	if s.DNS64 {
		conf.DNS64Prefs = []netip.Prefix{netip.MustParsePrefix("64:ff9b::/96")}
	}
	p, err := proxy.New(conf)
	if err != nil {
		return res, err
	}
	ctx := context.Background()
	if err = p.Start(ctx); err != nil {
		return res, err
	}
	defer func() { _ = p.Shutdown(ctx) }()
	res.Replies = make([]string, len(s.Queries))
	if s.Concurrent {
		var wg sync.WaitGroup
		errs := make([]error, len(s.Queries))
		for i, q := range s.Queries {
			wg.Go(func() {
				res.Replies[i], errs[i] = exchange(ctx, p.Addr(proxy.Proto(q.Network)).String(), q)
			})
		}
		wg.Wait()
		for _, err = range errs {
			if err != nil {
				return res, err
			}
		}
	} else {
		for i, q := range s.Queries {
			res.Replies[i], err = exchange(ctx, p.Addr(proxy.Proto(q.Network)).String(), q)
			if err != nil {
				return res, err
			}
		}
	}
	if s.UpstreamCase == "parallel" {
		mainCount := udpCount
		if s.UseTCPUpstream {
			mainCount = tcpCount
		}
		expected := uint64(len(s.Queries))
		deadline := time.Now().Add(time.Second)
		for mainCount.Load() < expected || otherUDP.Load() < expected {
			if time.Now().After(deadline) {
				return res, fmt.Errorf(
					"parallel upstream counters did not reach %d: main=%d other=%d",
					expected,
					mainCount.Load(),
					otherUDP.Load(),
				)
			}
			time.Sleep(time.Millisecond)
		}
	}
	if otherUDP != nil {
		res.OtherUDP = otherUDP.Load()
		res.OtherTCP = otherTCP.Load()
	}
	if !s.Concurrent {
		rec.mu.Lock()
		defer rec.mu.Unlock()
		for _, q := range s.Queries {
			wire, _ := hex.DecodeString(q.Wire)
			res.Stats = append(res.Stats, rec.lines[uint16(wire[0])<<8|uint16(wire[1])])
		}
	}
	res.UDP = udpCount.Load()
	res.TCP = tcpCount.Load()
	return res, nil
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	in.Buffer(make([]byte, 4096), 8<<20)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var s script
		err := json.Unmarshal(in.Bytes(), &s)
		var value result
		if err == nil {
			value, err = runScript(s)
		}
		if err != nil {
			_ = out.Encode(map[string]string{"err": err.Error()})
		} else {
			_ = out.Encode(map[string]result{"ok": value})
		}
	}
	if err := in.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
