// Command dnsmsg is the oracle of the Rust crate agh-dnsmsg.  It reads one JSON
// object per line, {"f": "<name>", "a": ["<hex>", ...]}, calls miekg/dns, and
// writes {"ok": "<hex>"} or {"err": "<hex>"}.
package main

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"

	"github.com/miekg/dns"
)

// describe writes everything that can be observed about a message.
func describe(out *bytes.Buffer, m *dns.Msg) {
	out.WriteString(m.String())
	fmt.Fprintf(out, "\nrcode %d", m.Rcode)
	for _, compress := range []bool{false, true} {
		m.Compress = compress
		fmt.Fprintf(out, "\nlen %d", m.Len())
		b, err := m.Pack()
		if err != nil {
			fmt.Fprintf(out, "\npack error %s", err)
		} else {
			fmt.Fprintf(out, "\npack %x", b)
		}
	}
}

func truncate(out *bytes.Buffer, m *dns.Msg, size int) {
	m.Compress = false
	m.Truncate(size)
	fmt.Fprintf(
		out,
		"\ntruncate %d: %v %v %d %d %d",
		size, m.Truncated, m.Compress, len(m.Answer), len(m.Ns), len(m.Extra),
	)
	if b, err := m.Pack(); err != nil {
		fmt.Fprintf(out, "\npack error %s", err)
	} else {
		fmt.Fprintf(out, "\npack %x", b)
	}
}

func num(b []byte) (n int) {
	n, err := strconv.Atoi(string(b))
	if err != nil {
		panic(err)
	}

	return n
}

var funcs = map[string]func(a [][]byte) (res []byte, err error){
	// unpack reads a message and shows it, also after an error.
	"unpack": func(a [][]byte) (res []byte, err error) {
		m := &dns.Msg{}
		out := &bytes.Buffer{}
		if err = m.Unpack(a[0]); err != nil {
			fmt.Fprintf(out, "error %s\n", err)
		}
		describe(out, m)
		truncate(out, m, num(a[1]))

		return out.Bytes(), nil
	},
	// build packs records with arbitrary names and strings.
	"build": func(a [][]byte) (res []byte, err error) {
		qname, rname, s1, s2 := string(a[0]), string(a[1]), string(a[2]), string(a[3])
		hdr := func(name string, t uint16) dns.RR_Header {
			return dns.RR_Header{Name: name, Rrtype: t, Class: dns.ClassINET, Ttl: 7}
		}
		m := &dns.Msg{
			Question: []dns.Question{{Name: qname, Qtype: dns.TypeA, Qclass: dns.ClassINET}},
			Answer: []dns.RR{
				&dns.CNAME{Hdr: hdr(rname, dns.TypeCNAME), Target: qname},
				&dns.TXT{Hdr: hdr(qname, dns.TypeTXT), Txt: []string{s1, s2}},
				&dns.MX{Hdr: hdr(qname, dns.TypeMX), Preference: 1, Mx: rname},
				&dns.NAPTR{Hdr: hdr(qname, dns.TypeNAPTR), Flags: s2, Replacement: rname},
			},
			Ns: []dns.RR{&dns.SOA{Hdr: hdr(qname, dns.TypeSOA), Ns: rname, Mbox: qname}},
			Extra: []dns.RR{
				&dns.URI{Hdr: hdr(rname, dns.TypeURI), Target: s1},
				&dns.CAA{Hdr: hdr(qname, dns.TypeCAA), Tag: s2, Value: s1},
				&dns.OPT{
					Hdr: dns.RR_Header{Name: ".", Rrtype: dns.TypeOPT, Class: 1232},
					Option: []dns.EDNS0{
						&dns.EDNS0_EDE{InfoCode: 15, ExtraText: s1},
						&dns.EDNS0_REPORTING{AgentDomain: rname},
					},
				},
			},
		}
		out := &bytes.Buffer{}
		describe(out, m)
		truncate(out, m, 512)

		return out.Bytes(), nil
	},
	// reply answers a request as the DNS server does.
	"reply": func(a [][]byte) (res []byte, err error) {
		req := &dns.Msg{}
		if err = req.Unpack(a[0]); err != nil {
			return nil, err
		}
		m := (&dns.Msg{}).SetRcode(req, num(a[1]))
		m.SetEdns0(uint16(num(a[2])), num(a[3]) == 1)
		out := &bytes.Buffer{}
		describe(out, m)

		return out.Bytes(), nil
	},
	// subnet packs an EDNS client subnet option.
	"subnet": func(a [][]byte) (res []byte, err error) {
		var ip net.IP
		if len(a[0]) > 0 {
			ip = a[0]
		}
		m := &dns.Msg{}
		m.SetEdns0(512, false)
		o := m.IsEdns0()
		o.Option = []dns.EDNS0{&dns.EDNS0_SUBNET{
			Code:          dns.EDNS0SUBNET,
			Family:        uint16(num(a[1])),
			SourceNetmask: uint8(num(a[2])),
			Address:       ip,
		}}
		out := &bytes.Buffer{}
		describe(out, m)

		return out.Bytes(), nil
	},
	"names": func(a [][]byte) (res []byte, err error) {
		s := string(a[0])

		return fmt.Appendf(nil, "%v %s", dns.IsFqdn(s), dns.Fqdn(s)), nil
	},
	"tables": func(a [][]byte) (res []byte, err error) {
		n, s := num(a[0]), string(a[1])
		t, tok := dns.StringToType[s]
		r, rok := dns.StringToRcode[s]

		return fmt.Appendf(
			nil,
			"%s %s %q %q %q %d %v %d %v",
			dns.Type(n), dns.Class(n), dns.TypeToString[uint16(n)], dns.RcodeToString[n],
			dns.ClassToString[uint16(n)], t, tok, r, rok,
		), nil
	},
}

func call(f func(a [][]byte) ([]byte, error), a [][]byte) (res []byte, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()

	return f(a)
}

func main() {
	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriterSize(os.Stdout, 1<<20)

	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			break
		}

		var req struct {
			F string   `json:"f"`
			A []string `json:"a"`
		}
		if err = json.Unmarshal(line, &req); err != nil {
			log.Fatalf("bad request %q: %s", line, err)
		}

		var a [][]byte
		for _, h := range req.A {
			b, decErr := hex.DecodeString(h)
			if decErr != nil {
				log.Fatalf("bad argument %q: %s", h, decErr)
			}
			a = append(a, b)
		}

		f, ok := funcs[req.F]
		if !ok {
			log.Fatalf("no function %q", req.F)
		}

		res, err := call(f, a)
		if err != nil {
			_, _ = fmt.Fprintf(out, "{\"err\":\"%x\"}\n", err.Error())
		} else {
			_, _ = fmt.Fprintf(out, "{\"ok\":\"%x\"}\n", res)
		}

		if in.Buffered() == 0 {
			_ = out.Flush()
		}
	}

	_ = out.Flush()
}
