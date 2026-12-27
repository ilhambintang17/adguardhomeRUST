package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"slices"
	"strings"

	"github.com/miekg/dns"
)

const fastestHost = "pick.fastest.test."

// fastestAnswer leaves at most one candidate address so the resolver never
// attempts a TCP probe (which uses ports 80 and 443). For the fixed A query,
// only the second upstream has a usable address, even though both answer.
func fastestAnswer(m *dns.Msg, second bool) {
	if len(m.Question) != 1 {
		return
	}
	q := m.Question[0]
	if q.Name == fastestHost && q.Qtype == dns.TypeA {
		m.Answer = []dns.RR{must(dns.NewRR(q.Name + " 300 IN A 0.0.0.0"))}
		if second {
			m.Answer = append(m.Answer, must(dns.NewRR(q.Name+" 300 IN A 127.0.0.1")))
		}
		return
	}

	hasAddress := false
	m.Answer = slices.DeleteFunc(m.Answer, func(rr dns.RR) bool {
		switch rr.(type) {
		case *dns.A, *dns.AAAA:
			extra := hasAddress
			hasAddress = true
			return extra
		default:
			return false
		}
	})
}

func (p *pair) checkFastestAddr() {
	raw := question(rand.New(rand.NewPCG(*seed, 7)), fastestHost, dns.TypeA)
	a, b := p.ask(newClient("udp", p.a, 1), newClient("udp", p.b, 1), raw)
	for _, side := range []struct {
		label string
		s     *server
		ans   answer
	}{{"A", p.a, a}, {"B", p.b, b}} {
		m := new(dns.Msg)
		err := m.Unpack(side.ans.raw)
		switch {
		case side.ans.err != nil:
			p.report("fastest_addr "+side.label, side.ans.err.Error())
		case err != nil:
			p.report("fastest_addr "+side.label, err.Error())
		case !sameID(raw, side.ans.raw) || m.Rcode != dns.RcodeSuccess || len(m.Answer) != 1:
			p.report("fastest_addr "+side.label, fmt.Sprintf("expected one answer matching the query, got %s", m))
		default:
			ip, ok := m.Answer[0].(*dns.A)
			if !ok || !ip.A.Equal(net.IPv4(127, 0, 0, 1)) {
				p.report("fastest_addr "+side.label, fmt.Sprintf("expected 127.0.0.1, got %s", m.Answer[0]))
			}
		}
		for i, stub := range []*stub{side.s.stub, side.s.stub2} {
			seen := stub.take()
			if !slices.ContainsFunc(seen, func(q string) bool { return strings.Contains(q, fastestHost) }) {
				p.report("fastest_addr "+side.label, fmt.Sprintf("the query did not reach upstream %d", i+1))
			}
		}
	}
}
