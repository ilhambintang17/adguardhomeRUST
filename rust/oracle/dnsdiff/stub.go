package main

import (
	"fmt"
	"hash/fnv"
	"net"
	"strings"

	"github.com/miekg/dns"
)

// stubAnswer builds a response that depends only on the question, so two
// servers that ask in a different order still get the same data.
func stubAnswer(r *dns.Msg, udp bool) (m *dns.Msg) {
	m = new(dns.Msg)
	m.SetReply(r)
	m.RecursionAvailable = true
	if len(r.Question) != 1 {
		m.Rcode = dns.RcodeFormatError
		return m
	}

	q := r.Question[0]
	name := strings.ToLower(q.Name)
	h := fnv.New32a()
	_, _ = h.Write([]byte(name))
	n := h.Sum32()
	ttl := []uint32{0, 5, 60, 300, 3600, 86400, 604800}[n%7]
	add := func(sec *[]dns.RR, format string, args ...any) {
		rr, err := dns.NewRR(fmt.Sprintf(format, args...))
		if err != nil {
			panic(err)
		}
		*sec = append(*sec, rr)
	}
	soa := func() { add(&m.Ns, "example. %d IN SOA ns.example. host.example. 1 7200 3600 1209600 %d", ttl, ttl/2) }
	first := name[:strings.IndexByte(name, '.')+1]
	kind := strings.TrimRight(first, "0123456789.")
	if o := r.IsEdns0(); o != nil {
		m.SetEdns0(1232, o.Do())
		for _, e := range o.Option {
			if s, ok := e.(*dns.EDNS0_SUBNET); ok {
				c := *s
				c.SourceScope = c.SourceNetmask
				m.IsEdns0().Option = append(m.IsEdns0().Option, &c)
			}
		}
	}

	switch kind {
	case "nx":
		m.Rcode = dns.RcodeNameError
		soa()
	case "nxbare":
		m.Rcode = dns.RcodeNameError
	case "sf":
		m.Rcode = dns.RcodeServerFailure
	case "rf":
		m.Rcode = dns.RcodeRefused
	case "nodata":
		soa()
	case "empty":
	case "ad":
		m.AuthenticatedData = true
		add(&m.Answer, "%s %d IN A 192.0.2.%d", q.Name, ttl, n%250+1)
		if o := r.IsEdns0(); o != nil && o.Do() {
			add(&m.Answer, "%s %d IN RRSIG A 13 2 %d 20300101000000 20200101000000 1 example. AAAA", q.Name, ttl, ttl)
		}
	default:
		answerType(m, q, kind, n, ttl, add, soa)
	}

	if udp && m.Len() > 1232 {
		m.Truncated = true
		m.Answer = nil
	}

	return m
}

func answerType(
	m *dns.Msg,
	q dns.Question,
	kind string,
	n, ttl uint32,
	add func(sec *[]dns.RR, format string, args ...any),
	soa func(),
) {
	owner := q.Name
	switch kind {
	case "cname", "cnblock":
		t := "target.example."
		if kind == "cnblock" {
			t = "tracker.blocked.test."
		}
		add(&m.Answer, "%s %d IN CNAME mid.example.", owner, ttl)
		add(&m.Answer, "mid.example. %d IN CNAME %s", ttl/2, t)
		owner = t
	}

	switch q.Qtype {
	case dns.TypeA:
		cnt := n%4 + 1
		if kind == "many" {
			cnt = 120
		} else if kind == "badip" {
			add(&m.Answer, "%s %d IN A 203.0.113.66", owner, ttl)
		} else if kind == "bogus" {
			add(&m.Answer, "%s %d IN A 198.51.100.44", owner, ttl)
			return
		}
		for i := range cnt {
			add(&m.Answer, "%s %d IN A 192.0.%d.%d", owner, ttl+i, 2+n%3, (n+i)%250+1)
		}
	case dns.TypeAAAA:
		if kind == "vfour" {
			soa()
			return
		}
		add(&m.Answer, "%s %d IN AAAA 2001:db8::%x", owner, ttl, n&0xffff)
	case dns.TypeTXT:
		add(&m.Answer, "%s %d IN TXT \"v=%d\" \"second \\\"q\\\"\"", owner, ttl, n)
		if kind == "many" {
			for i := range 30 {
				add(&m.Answer, "%s %d IN TXT \"%d-%s\"", owner, ttl, i, strings.Repeat("x", 120))
			}
		}
	case dns.TypeMX:
		add(&m.Answer, "%s %d IN MX 10 mail.example.", owner, ttl)
		add(&m.Extra, "mail.example. %d IN A 192.0.2.9", ttl)
	case dns.TypeHTTPS:
		add(&m.Answer, "%s %d IN HTTPS 1 . alpn=\"h2,h3\" port=8443 ipv4hint=192.0.2.8,192.0.2.9 ipv6hint=2001:db8::8 ech=AEX+DQ==", owner, ttl)
	case dns.TypeSVCB:
		add(&m.Answer, "%s %d IN SVCB 1 svc.example. alpn=dot port=853", owner, ttl)
	case dns.TypeSRV:
		add(&m.Answer, "%s %d IN SRV 1 2 443 srv.example.", owner, ttl)
	case dns.TypePTR:
		add(&m.Answer, "%s %d IN PTR ptr-%d.example.", owner, ttl, n%1000)
	case dns.TypeNS:
		add(&m.Answer, "%s %d IN NS ns1.example.", owner, ttl)
	case dns.TypeCAA:
		add(&m.Answer, "%s %d IN CAA 0 issue \"ca.example\"", owner, ttl)
	case dns.TypeSOA:
		add(&m.Answer, "%s %d IN SOA ns.example. host.example. 1 2 3 4 5", owner, ttl)
	case dns.TypeDS:
		add(&m.Answer, "%s %d IN DS 1 13 2 %064X", owner, ttl, n)
	case dns.TypeNAPTR:
		add(&m.Answer, "%s %d IN NAPTR 1 2 \"s\" \"SIP+D2U\" \"\" _sip._udp.example.", owner, ttl)
	case 65280:
		add(&m.Answer, "%s %d IN TYPE65280 \\# 4 DEADBEEF", owner, ttl)
	default:
		soa()
	}
}

func runStub(addr string) {
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: addr, Net: network, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			_, udp := w.RemoteAddr().(*net.UDPAddr)
			m := stubAnswer(r, udp)
			m.Compress = true
			_ = w.WriteMsg(m)
		})}
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() { panic(srv.ListenAndServe()) }()
		<-ready
	}
}
