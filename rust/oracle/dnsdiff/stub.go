package main

import (
	"fmt"
	"hash/fnv"
	"net"
	"strings"
	"sync"
	"time"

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
	if strings.EqualFold(q.Name, "dns.example.com.") {
		// The host of the encrypted upstream.
		if q.Qtype == dns.TypeA {
			m.Answer = []dns.RR{must(dns.NewRR(q.Name + " 300 IN A 127.0.0.1"))}
		}

		return m
	}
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
	case dns.TypeTLSA:
		add(&m.Answer, "%s %d IN TLSA 3 1 1 %064x", owner, ttl, n)
	case dns.TypeSSHFP:
		add(&m.Answer, "%s %d IN SSHFP 4 2 %064x", owner, ttl, n)
	case dns.TypeDNSKEY:
		add(&m.Answer, "%s %d IN DNSKEY 257 3 13 mdsswUyr3DPW132mOi8V9xESWE8jTo0dxCjjnopKl+GqJxpVXckHAeF+KkxLbxILfDLUT0rAK9iUzy1L53eKGQ==", owner, ttl)
	case dns.TypeNSEC:
		add(&m.Answer, "%s %d IN NSEC next.example. A MX RRSIG NSEC TYPE1234", owner, ttl)
	case dns.TypeNSEC3PARAM:
		add(&m.Answer, "%s %d IN NSEC3PARAM 1 0 12 AABBCCDD", owner, ttl)
	case dns.TypeHINFO:
		add(&m.Answer, "%s %d IN HINFO \"cpu\" \"o\\\"s\"", owner, ttl)
	case dns.TypeLOC:
		add(&m.Answer, "%s %d IN LOC 51 30 12.748 N 0 7 39.611 W 10.00m 1m 10000m 10m", owner, ttl)
	case dns.TypeURI:
		add(&m.Answer, "%s %d IN URI 10 1 \"https://example.org/\"", owner, ttl)
	case dns.TypeDNAME:
		add(&m.Answer, "%s %d IN DNAME other.example.", owner, ttl)
	case dns.TypeCERT:
		add(&m.Answer, "%s %d IN CERT 1 2 13 AQID", owner, ttl)
	case dns.TypeRP:
		add(&m.Answer, "%s %d IN RP a.example. b.example.", owner, ttl)
	case dns.TypeSPF:
		add(&m.Answer, "%s %d IN SPF \"v=spf1 -all\"", owner, ttl)
	case dns.TypeEUI48:
		add(&m.Answer, "%s %d IN EUI48 00-11-22-33-44-55", owner, ttl)
	case dns.TypeOPENPGPKEY:
		add(&m.Answer, "%s %d IN OPENPGPKEY AQID", owner, ttl)
	case 65280:
		add(&m.Answer, "%s %d IN TYPE65280 \\# 4 DEADBEEF", owner, ttl)
	default:
		soa()
	}
}

// stub is an upstream that records what it is asked.
type stub struct {
	mu      sync.Mutex
	seen    []string
	ids     map[uint16]struct{}
	from    map[string]struct{}
	udp     int
	closers []func()

	// adverse makes some names misbehave.
	adverse bool
}

// record remembers a query without the values that differ on every run.
func (s *stub) record(r *dns.Msg, from net.Addr) {
	_, udp := from.(*net.UDPAddr)
	c := r.Copy()
	c.Id = 0
	s.mu.Lock()
	defer s.mu.Unlock()
	if udp {
		s.udp++
		s.ids[r.Id] = struct{}{}
		s.from[from.String()] = struct{}{}
	}
	if len(c.Question) == 1 && c.Question[0].Name == "ready.example." {
		return
	}
	s.seen = append(s.seen, fmt.Sprintf("%s %s", from.Network(), strings.ReplaceAll(c.String(), "\n", " ")))
}

// take returns the recorded queries and forgets them.
func (s *stub) take() (seen []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	seen, s.seen = s.seen, nil

	return seen
}

func (s *stub) close() {
	for _, f := range s.closers {
		f()
	}
}

// misbehave handles the names that test how a server treats a bad upstream.  It
// returns false if the answer is still to be sent.
func misbehave(w dns.ResponseWriter, r, m *dns.Msg, udp bool) (done bool) {
	if len(r.Question) != 1 {
		return false
	}
	first, _, _ := strings.Cut(strings.ToLower(r.Question[0].Name), ".")
	switch strings.TrimRight(first, "0123456789") {
	case "drop":
		return true
	case "slow":
		// Under the timeout of the scenario.
		time.Sleep(60 * time.Millisecond)
	case "close":
		if !udp {
			_ = w.Close()
		}

		return true
	case "badid":
		m.Id++
	case "badq":
		m.Question = []dns.Question{{Name: "other.example.", Qtype: r.Question[0].Qtype, Qclass: 1}}
	case "noq":
		m.Question = nil
	case "query":
		m.Response = false
	case "garbage":
		_, _ = w.Write([]byte{byte(r.Id >> 8), byte(r.Id), 0x81, 0x80, 0, 1, 0, 9, 0, 0, 0, 0, 3, 'x'})

		return true
	case "short":
		_, _ = w.Write([]byte{byte(r.Id >> 8), byte(r.Id), 0x81})

		return true
	case "tcponly":
		if udp {
			m.Truncated = true
			m.Answer = nil
		}
	}

	return false
}

func runStub(addr string, adverse bool, modify func(*dns.Msg)) (s *stub) {
	s = &stub{adverse: adverse, ids: map[uint16]struct{}{}, from: map[string]struct{}{}}
	for _, network := range []string{"udp", "tcp"} {
		srv := &dns.Server{Addr: addr, Net: network, Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			s.record(r, w.RemoteAddr())
			_, udp := w.RemoteAddr().(*net.UDPAddr)
			m := stubAnswer(r, udp)
			m.Compress = true
			if s.adverse && misbehave(w, r, m, udp) {
				return
			}
			if modify != nil {
				modify(m)
			}
			_ = w.WriteMsg(m)
		})}
		ready := make(chan struct{})
		srv.NotifyStartedFunc = func() { close(ready) }
		go func() { check(srv.ListenAndServe()) }()
		<-ready
		s.closers = append(s.closers, func() { _ = srv.Shutdown() })
	}

	return s
}
