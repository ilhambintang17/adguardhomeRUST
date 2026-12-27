// Command x509chain builds random certificate chains and verifies them with
// crypto/x509.  It is the oracle of the chain verification differential test of
// agh-net.
//
// One request per line: {"seed":1,"profile":"policy"}.  One response per line.
package main

import (
	"bufio"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math/big"
	mrand "math/rand/v2"
	"os"
	"strings"
	"time"
)

type request struct {
	Seed    uint64 `json:"seed"`
	Profile string `json:"profile"`
}

type response struct {
	Certs  [][]byte `json:"certs"`
	Parse  []string `json:"parse"`
	Roots  []int    `json:"roots"`
	Inters []int    `json:"inters"`
	DNS    string   `json:"dns"`
	Error  string   `json:"error"`
}

// keys are fixed so that a seed always gives the same scenario.
var keys = func() (k []ed25519.PrivateKey) {
	for i := range 8 {
		seed := sha256.Sum256([]byte{byte(i)})
		k = append(k, ed25519.NewKeyFromSeed(seed[:]))
	}

	return k
}()

type gen struct {
	*mrand.Rand
	profile string
}

func (g gen) chance(percent int) bool { return g.IntN(100) < percent }

func pick[T any](g gen, v ...T) T { return v[g.IntN(len(v))] }

func tlv(tag byte, parts ...[]byte) []byte {
	var body []byte
	for _, p := range parts {
		body = append(body, p...)
	}

	out := []byte{tag}
	switch n := len(body); {
	case n < 128:
		out = append(out, byte(n))
	case n < 256:
		out = append(out, 0x81, byte(n))
	default:
		var b [2]byte
		binary.BigEndian.PutUint16(b[:], uint16(n))
		out = append(out, 0x82, b[0], b[1])
	}

	return append(out, body...)
}

func seq(parts ...[]byte) []byte { return tlv(0x30, parts...) }

// Policy OIDs: anyPolicy, a few ordinary ones, one with a component which does
// not fit 32 bits.
var (
	anyOID = []byte{0x55, 0x1d, 0x20, 0x00}
	oids   = [][]byte{
		{0x2a, 0x01},
		{0x2a, 0x02},
		{0x2a, 0x03},
		{0x2a, 0x90, 0x80, 0x80, 0x80, 0x80, 0x01},
	}
)

func (g gen) oid(anyPercent int) []byte {
	if g.chance(anyPercent) {
		return anyOID
	}

	n := 3
	if g.chance(5) {
		n = len(oids)
	}

	return oids[g.IntN(n)]
}

func ext(last int, critical bool, value []byte) pkix.Extension {
	return pkix.Extension{Id: asn1.ObjectIdentifier{2, 5, 29, last}, Critical: critical, Value: value}
}

func (g gen) small(n int) []byte { return []byte{byte(g.IntN(n))} }

// policyExtensions are the four policy related extensions.
func (g gen) policyExtensions(isCA bool) (out []pkix.Extension) {
	heavy := g.profile == "policy"
	if heavy && g.chance(92) || g.chance(10) {
		var list, seen [][]byte
		for range 1 + g.IntN(3) {
			o := g.oid(25)
			dup := false
			for _, s := range seen {
				dup = dup || string(s) == string(o)
			}

			if !dup || g.chance(2) {
				seen = append(seen, o)
				list = append(list, seq(tlv(6, o)))
			}
		}

		out = append(out, ext(32, false, seq(list...)))
	}

	if !isCA {
		if g.chance(8) {
			out = append(out, ext(36, true, seq(tlv(0x80, g.small(2)))))
		}

		return out
	}

	if heavy && g.chance(55) || g.chance(5) {
		var list [][]byte
		for range 1 + g.IntN(4) {
			pair := [][]byte{tlv(6, g.oid(3)), tlv(6, g.oid(3))}
			if g.chance(1) {
				pair = append(pair, tlv(5))
			}

			list = append(list, seq(pair...))
		}

		out = append(out, ext(33, false, seq(list...)))
	}

	if heavy && g.chance(45) || g.chance(5) {
		var list [][]byte
		if g.chance(75) {
			list = append(list, tlv(0x80, g.small(4)))
		}

		if g.chance(40) {
			list = append(list, tlv(0x81, g.small(4)))
		}

		out = append(out, ext(36, true, seq(list...)))
	}

	if heavy && g.chance(25) || g.chance(3) {
		out = append(out, ext(54, true, tlv(2, g.small(4))))
	}

	return out
}

var (
	domains = []string{
		"example.com", "Example.COM", "a.example.com", "b.a.example.com", "bad.com",
		"x.bad.com", "a-a.com", "a.a.com", "a.com", "com", "testexample.com",
	}
	mails = []string{
		"user@example.com", "User@Example.com", "user@a.example.com", "u.x@bad.com",
		`"a b"@example.com`, `a\ b@example.com`, `a\@b@bad.com`, "bad.com", "@bad.com", "a..b@bad.com",
	}
	uris = []string{
		"https://example.com/", "https://a.example.com:8443/x", "https://bad.com/", "https://x.BAD.com/",
		"https://:80/", "https://bad.com:/", "https://[::1]/", "https://[::1]:80/", "https://1.2.3.4/",
		"https://1.2.3.4:5/", "urn:uuid:1", "https:///p", "http://[fe80::1%25eth0]/", "spiffe://a.com/w",
		"https://[bad.com]/", "https://u@bad.com:80/", "https://a:b:80/", "https://example.com./",
	}
)

func (g gen) dnsName() string {
	d := pick(g, domains...)
	switch g.IntN(20) {
	case 0:
		return "*." + d
	case 1:
		return "." + d
	case 2:
		return d + "."
	case 3:
		return pick(g, "", "*", "a b.com", "a..com", "*.com")
	}

	return d
}

func (g gen) ip() []byte {
	if g.chance(70) {
		return []byte{10, byte(g.IntN(3)), byte(g.IntN(3)), byte(g.IntN(3))}
	}

	ip := make([]byte, 16)
	ip[0], ip[1], ip[2], ip[15] = 0x20, 0x01, byte(g.IntN(3)), byte(g.IntN(3))

	return ip
}

func (g gen) san(leaf bool) (out []pkix.Extension) {
	if !(leaf && g.chance(90) || g.chance(15)) {
		return nil
	}

	var list [][]byte
	heavy := g.profile == "names"
	n := g.IntN(3)
	if heavy {
		n = g.IntN(5)
	}

	for range n {
		switch g.IntN(4) {
		case 0:
			list = append(list, tlv(0x81, []byte(pick(g, mails[:7]...))))
		case 1:
			list = append(list, tlv(0x82, []byte(g.dnsName())))
		case 2:
			u := pick(g, uris...)
			if g.chance(70) {
				u = pick(g, uris[:6]...)
			}

			list = append(list, tlv(0x86, []byte(u)))
		default:
			list = append(list, tlv(0x87, g.ip()))
		}
	}

	if leaf && g.chance(80) {
		list = append(list, tlv(0x82, []byte("example.com")))
	}

	return []pkix.Extension{ext(17, false, seq(list...))}
}

func (g gen) subtrees() (out [][]byte) {
	// Up to eleven, to also cover sorting and searching.
	n := 1 + g.IntN(3)
	if g.chance(12) {
		n = 4 + g.IntN(8)
	}

	for range n {
		var name []byte
		switch g.IntN(4) {
		case 0:
			m := pick(g, mails[:7]...)
			switch g.IntN(3) {
			case 0:
				m = pick(g, domains...)
			case 1:
				m = "." + pick(g, domains...)
			}

			name = tlv(0x81, []byte(m))
		case 1:
			d := pick(g, domains...)
			switch g.IntN(10) {
			case 0, 1:
				d = "." + d
			case 2:
				d = ""
			}

			name = tlv(0x82, []byte(d))
		case 2:
			d := pick(g, domains...)
			switch g.IntN(10) {
			case 0, 1:
				d = "." + d
			case 2:
				d = ""
			}

			name = tlv(0x86, []byte(d))
		default:
			ip := g.ip()
			mask := make([]byte, len(ip))
			bits := pick(g, 0, 8, 16, 20, 24, 31, 8*len(ip))
			for i := range bits {
				mask[i/8] |= 0x80 >> (i % 8)
			}

			name = tlv(0x87, ip, mask)
		}

		out = append(out, seq(name))
	}

	return out
}

func (g gen) constraints() []pkix.Extension {
	if !(g.profile == "names" && g.chance(70) || g.chance(5)) {
		return nil
	}

	var parts [][]byte
	p, e := g.chance(45), g.chance(60)
	if p || !e {
		parts = append(parts, tlv(0xa0, g.subtrees()...))
	}

	if e {
		parts = append(parts, tlv(0xa1, g.subtrees()...))
	}

	return []pkix.Extension{ext(30, true, seq(parts...))}
}

type node struct {
	name string
	key  ed25519.PrivateKey
	der  []byte
	cert *x509.Certificate
}

// make creates the certificate of n signed by parent, which may be n itself.
func (g gen) make(n *node, parent *node, serial int, leaf, isCA bool) {
	now := time.Now()
	t := &x509.Certificate{
		SerialNumber: big.NewInt(int64(serial + 1)),
		Subject:      pkix.Name{CommonName: n.name},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(100 * time.Hour),
	}
	if g.chance(1) {
		t.NotAfter = now.Add(-time.Minute)
		t.NotBefore = time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
		t.NotAfter = time.Date(2001, 1, 1, 0, 0, 0, 0, time.UTC)
	}

	if g.chance(30) {
		t.SubjectKeyId = []byte{byte(g.IntN(3))}
	}

	if g.chance(5) {
		t.KeyUsage = pick(g, x509.KeyUsageCertSign, x509.KeyUsageDigitalSignature)
	}

	if isCA && !g.chance(1) || leaf && g.chance(3) {
		body := [][]byte{}
		if isCA {
			body = append(body, tlv(1, []byte{0xff}))
		}

		if g.chance(5) {
			body = append(body, tlv(2, g.small(3)))
		}

		t.ExtraExtensions = append(t.ExtraExtensions, ext(19, true, seq(body...)))
	}

	if g.chance(8) {
		var list []x509.ExtKeyUsage
		for range 1 + g.IntN(2) {
			list = append(list, pick(g, x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageServerAuth,
				x509.ExtKeyUsageClientAuth, x509.ExtKeyUsageAny))
		}

		t.ExtKeyUsage = list
		if g.chance(20) {
			t.UnknownExtKeyUsage = []asn1.ObjectIdentifier{{1, 2, 3, 4}}
			if g.chance(50) {
				t.ExtKeyUsage = nil
			}
		}
	}

	if g.chance(1) {
		t.ExtraExtensions = append(t.ExtraExtensions, pkix.Extension{
			Id: asn1.ObjectIdentifier{1, 2, 3}, Critical: true, Value: []byte{5, 0},
		})
	}

	t.ExtraExtensions = append(t.ExtraExtensions, g.policyExtensions(isCA)...)
	t.ExtraExtensions = append(t.ExtraExtensions, g.san(leaf)...)
	if isCA {
		t.ExtraExtensions = append(t.ExtraExtensions, g.constraints()...)
	}

	issuer := t
	signer := n.key
	if parent != n {
		issuer = &x509.Certificate{
			Subject:      pkix.Name{CommonName: parent.name},
			PublicKey:    parent.key.Public(),
			SubjectKeyId: nil,
		}
		if parent.cert != nil {
			issuer = parent.cert
		} else if g.chance(30) {
			issuer.SubjectKeyId = []byte{byte(g.IntN(3))}
		}

		signer = parent.key
	}

	der, err := x509.CreateCertificate(rand.Reader, t, issuer, n.key.Public(), signer)
	if err != nil {
		panic(err)
	}

	n.der = der
}

func (g gen) scenario() (res response) {
	key := func() ed25519.PrivateKey { return keys[g.IntN(len(keys))] }

	// The main path, from the root to the leaf.  A repeated name makes a
	// self-issued certificate.
	depth := pick(g, 0, 1, 2, 2, 3, 3, 4, 5)
	path := []*node{{name: "root", key: key()}}
	for i := range depth {
		name := fmt.Sprintf("ca%d", i)
		if g.chance(12) {
			name = path[len(path)-1].name
		}

		path = append(path, &node{name: name, key: key()})
	}

	path = append(path, &node{name: "leaf", key: key()})

	var all []*node
	var roots, inters []*node
	serial := 0
	add := func(n, parent *node, leaf, isCA bool) {
		g.make(n, parent, serial, leaf, isCA)
		serial++
		n.cert, _ = x509.ParseCertificate(n.der)
		all = append(all, n)
	}

	add(path[0], path[0], false, true)
	roots = append(roots, path[0])
	for i := 1; i < len(path); i++ {
		leaf := i == len(path)-1
		parent := path[i-1]
		if g.chance(2) {
			parent = &node{name: parent.name, key: key()}
		}

		add(path[i], parent, leaf, !leaf)
		if !leaf {
			inters = append(inters, path[i])
		}
	}

	// Alternative certificates for names of the path.
	extra := pick(g, 0, 0, 0, 1, 2, 3)
	for range extra {
		if len(path) < 3 {
			break
		}

		i := 1 + g.IntN(len(path)-2)
		alt := &node{name: path[i].name, key: path[i].key}
		if g.chance(15) {
			alt.key = key()
		}

		j := i - 1
		if g.chance(25) {
			j = g.IntN(len(path) - 1)
		}

		add(alt, path[j], false, true)
		if g.chance(15) {
			roots = append(roots, alt)
		} else {
			inters = append(inters, alt)
		}
	}

	g.Shuffle(len(inters), func(i, j int) { inters[i], inters[j] = inters[j], inters[i] })
	leaf := path[len(path)-1]
	if g.chance(1) {
		roots = append(roots, leaf)
	}

	index := map[*node]int{}
	// The leaf goes first.
	ordered := append([]*node{leaf}, all...)
	parsed := []*x509.Certificate{}
	for _, n := range ordered {
		if _, ok := index[n]; ok {
			continue
		}

		index[n] = len(res.Certs)
		res.Certs = append(res.Certs, n.der)
		c, err := x509.ParseCertificate(n.der)
		msg := ""
		if err != nil {
			msg = err.Error()
		}

		res.Parse = append(res.Parse, msg)
		parsed = append(parsed, c)
	}

	res.Roots, res.Inters = []int{}, []int{}
	for _, n := range roots {
		res.Roots = append(res.Roots, index[n])
	}

	for _, n := range inters {
		res.Inters = append(res.Inters, index[n])
	}

	if g.chance(10) {
		res.DNS = pick(g, "example.com", "EXAMPLE.com.", "bad.com", "[::1]", "10.0.0.1", "[10.1.1.1]",
			"fe80::1%eth0", "::ffff:10.0.0.1", "a.example.com", "*.com", ".")
	}

	if strings.Join(res.Parse, "") != "" {
		return res
	}

	opts := x509.VerifyOptions{DNSName: res.DNS, Roots: x509.NewCertPool(), Intermediates: x509.NewCertPool()}
	for _, i := range res.Roots {
		opts.Roots.AddCert(parsed[i])
	}

	for _, i := range res.Inters {
		opts.Intermediates.AddCert(parsed[i])
	}

	if _, err := parsed[0].Verify(opts); err != nil {
		res.Error = err.Error()
	}

	return res
}

func main() {
	in := bufio.NewScanner(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for in.Scan() {
		var req request
		if err := json.Unmarshal(in.Bytes(), &req); err != nil {
			panic(err)
		}

		g := gen{Rand: mrand.New(mrand.NewPCG(req.Seed, 1)), profile: req.Profile}
		if err := out.Encode(map[string]any{"ok": g.scenario()}); err != nil {
			panic(err)
		}
	}
}
