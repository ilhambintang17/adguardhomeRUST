package main

import (
	"fmt"
	"math/rand/v2"
	"net"
	"strings"

	"github.com/miekg/dns"
)

var kinds = strings.Fields(`nx nxbare sf rf nodata empty ad cname cnblock many badip bogus vfour host
host host host host host www api cdn`)

var fixed = strings.Fields(`blocked.test sub.blocked.test a.b.blocked.test ok.blocked.test hosts.test
h2.hosts.test exact.test x.exact.test re123.test re.test rwa.test rwaaaa.test rwcname.test rwmx.test
rwnx.test rwref.test rwptr.test rwtxt.test rwhttps.test rwsrv.test typea.test nottype.test cli.test
imp.test deny.test in.deny.test part-ad-x.test wild.w.test six.test legacy.test star.legacy2.test
a.legacy2.test legcname.test www.google.com www.youtube.com duckduckgo.com www.bing.com yandex.ru
pixabay.com ecosia.org www.facebook.com tiktok.com localhost
use-application-dns.net _dns.resolver.arpa mask.icloud.com 1.2.0.192.in-addr.arpa
1.0.168.192.in-addr.arpa 5.1.168.192.in-addr.arpa 1.0.0.127.in-addr.arpa blockedhost.test
b.8.b.d.0.1.0.0.2.ip6.arpa example.org ip6.arpa in-addr.arpa .
8.b.d.0.1.0.0.2.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa ipv4only.arpa up.special.test
b.up.special.test dnssec.test xn--bcher-kva.test long-label-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test`)

// dropped are the hosts that the servers do not answer over UDP.  Each costs a
// full client timeout, so they are asked rarely.
var dropped = strings.Fields("version.bind id.server hostname.bind")

var qtypes = []uint16{
	dns.TypeA, dns.TypeA, dns.TypeA, dns.TypeA, dns.TypeA, dns.TypeAAAA, dns.TypeAAAA, dns.TypeAAAA,
	dns.TypeHTTPS, dns.TypeHTTPS, dns.TypeTXT, dns.TypeMX, dns.TypeCNAME, dns.TypeSVCB, dns.TypeSRV,
	dns.TypePTR, dns.TypeNS, dns.TypeSOA, dns.TypeCAA, dns.TypeDS, dns.TypeNAPTR, 65280, dns.TypeANY,
	dns.TypeAXFR, dns.TypeIXFR, dns.TypeOPT, dns.TypeTLSA, dns.TypeSSHFP, dns.TypeDNSKEY, dns.TypeNSEC,
	dns.TypeNSEC3PARAM, dns.TypeHINFO, dns.TypeLOC, dns.TypeURI, dns.TypeDNAME, dns.TypeCERT, dns.TypeRP,
	dns.TypeSPF, dns.TypeEUI48, dns.TypeOPENPGPKEY,
}

// adverseKinds are the names that make the stub misbehave, see [misbehave].
var adverseKinds = strings.Fields("drop slow slow slow close badid badq noq query garbage short tcponly tcponly")

// overlapWords build the names that many rules of lists 4 and 5 match.
var (
	overlapWords = strings.Fields("ads track cdn img ad stat x pix ads.com ov metric")
	overlapTails = strings.Fields("ov.test ads.ov.test cdn.ov.test")
)

// qtype returns a random type.  Address types are about half of all.
func qtype(r *rand.Rand) uint16 {
	if r.IntN(4) == 0 {
		return dns.TypeA
	}

	return qtypes[r.IntN(len(qtypes))]
}

func randCase(r *rand.Rand, s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'a' && c <= 'z' && r.IntN(2) == 0 {
			b[i] = c - 32
		}
	}

	return string(b)
}

// genQuery returns one random packet.  names is the size of the random name
// pool, which controls the cache hit rate.
func genQuery(r *rand.Rand, names int, opts *options) (raw []byte) {
	m := new(dns.Msg)
	m.Id = uint16(r.Uint32())
	m.RecursionDesired = r.IntN(20) != 0
	m.CheckingDisabled = r.IntN(15) == 0
	m.AuthenticatedData = r.IntN(15) == 0

	var name string
	switch r.IntN(12) {
	case 10, 11:
		name = overlapTails[r.IntN(len(overlapTails))]
		for range r.IntN(3) {
			name = overlapWords[r.IntN(len(overlapWords))] + "." + name
		}
	case 0, 1, 2, 3:
		name = fixed[r.IntN(len(fixed))]
	case 4:
		name = fmt.Sprintf("ad%d.list.test", r.IntN(names))
	default:
		name = fmt.Sprintf("%s%d.example", kinds[r.IntN(len(kinds))], r.IntN(names))
	}
	if l := opts.Suffixes; len(l) > 0 && r.IntN(2) == 0 {
		name = fmt.Sprintf("%s%d.%s", kinds[r.IntN(len(kinds))], r.IntN(names), l[r.IntN(len(l))])
	}
	if opts.Adverse && r.IntN(12) == 0 {
		name = fmt.Sprintf("%s%d.example", adverseKinds[r.IntN(len(adverseKinds))], r.IntN(names))
	}
	if r.IntN(300) == 0 {
		name = dropped[r.IntN(len(dropped))]
	}
	name = dns.Fqdn(name)
	if r.IntN(12) == 0 {
		name = randCase(r, name)
	}

	q := dns.Question{Name: name, Qtype: qtype(r), Qclass: dns.ClassINET}
	if strings.HasSuffix(strings.ToLower(name), ".arpa.") && r.IntN(4) != 0 {
		q.Qtype = dns.TypePTR
	}
	switch r.IntN(200) {
	case 0:
		q.Qclass = dns.ClassCHAOS
	case 1:
		q.Qclass = dns.ClassANY
	}
	m.Question = []dns.Question{q}
	switch r.IntN(400) {
	case 0:
		m.Question = append(m.Question, dns.Question{Name: "two.test.", Qtype: dns.TypeA, Qclass: 1})
	case 1:
		m.Question = nil
	case 2:
		m.Opcode = dns.OpcodeNotify
	case 3:
		m.Opcode = dns.OpcodeStatus
	case 4:
		m.Zero = true
	}

	addEDNS(r, m)
	raw, err := m.Pack()
	if err != nil {
		panic(fmt.Errorf("packing %v: %w", m, err))
	}

	return raw
}

func addEDNS(r *rand.Rand, m *dns.Msg) {
	if r.IntN(3) != 0 {
		return
	}

	size := []uint16{0, 512, 1232, 4096, 65535}[r.IntN(5)]
	m.SetEdns0(size, r.IntN(2) == 0)
	o := m.IsEdns0()
	switch r.IntN(8) {
	case 0:
		o.Option = append(o.Option, &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 1, SourceNetmask: 24, Address: net.IP{198, 51, 100, 0},
		})
	case 1:
		o.Option = append(o.Option, &dns.EDNS0_SUBNET{
			Code: dns.EDNS0SUBNET, Family: 2, SourceNetmask: 48, Address: net.ParseIP("2001:db8:1::"),
		})
	case 2:
		o.Option = append(o.Option, &dns.EDNS0_COOKIE{Code: dns.EDNS0COOKIE, Cookie: "0102030405060708"})
	case 3:
		o.Option = append(o.Option, &dns.EDNS0_PADDING{Padding: make([]byte, 16)})
	case 4:
		o.Option = append(o.Option, &dns.EDNS0_NSID{Code: dns.EDNS0NSID})
	}
}

// mutate corrupts a packet for the malformed-input run.
func mutate(r *rand.Rand, raw []byte) (res []byte) {
	res = append([]byte(nil), raw...)
	switch r.IntN(4) {
	case 0:
		return res[:r.IntN(len(res))]
	case 1:
		for range 1 + r.IntN(4) {
			res[r.IntN(len(res))] = byte(r.Uint32())
		}
	case 2:
		return append(res, make([]byte, r.IntN(20))...)
	case 3:
		// Keep the header sane so that the body parser gets the work.
		if len(res) > 13 {
			res[12+r.IntN(len(res)-12)] = byte(r.Uint32())
		}
	}

	return res
}

// question packs a plain query.
func question(r *rand.Rand, host string, typ uint16) (raw []byte) {
	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), typ)
	m.Id = uint16(r.Uint32())

	return must(m.Pack())
}
