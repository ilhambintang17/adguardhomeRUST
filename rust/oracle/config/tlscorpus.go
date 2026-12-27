package main

import (
	"crypto"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"time"
)

// tlsCase is one generated input of the tls_validate operation.
type tlsCase struct {
	Name       string `json:"name"`
	Cert       []byte `json:"cert"`
	Key        []byte `json:"key"`
	Root       []byte `json:"root"`
	ServerName string `json:"server_name"`
}

type corpusCert struct {
	cert *x509.Certificate
	key  crypto.Signer
	pem  []byte
}

func corpusKey(kind string) (crypto.Signer, error) {
	switch kind {
	case "p224":
		return ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	case "p256":
		return ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	case "p384":
		return ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	case "p521":
		return ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	case "rsa":
		return rsa.GenerateKey(rand.Reader, 2048)
	case "rsa1024":
		return rsa.GenerateKey(rand.Reader, 1024)
	case "rsa3p":
		return rsa.GenerateMultiPrimeKey(rand.Reader, 3, 2048)
	case "ed25519":
		_, k, err := ed25519.GenerateKey(rand.Reader)
		return k, err
	case "mldsa44":
		return mldsa.GenerateKey(mldsa.MLDSA44())
	case "mldsa65":
		return mldsa.GenerateKey(mldsa.MLDSA65())
	case "mldsa87":
		return mldsa.GenerateKey(mldsa.MLDSA87())
	}

	return nil, fmt.Errorf("unknown key kind %q", kind)
}

func makeCorpusCert(
	kind string,
	tmpl *x509.Certificate,
	parent *corpusCert,
) (c *corpusCert, err error) {
	key, err := corpusKey(kind)
	if err != nil {
		return nil, err
	}

	issuer, signer := tmpl, key
	if parent != nil {
		issuer, signer = parent.cert, parent.key
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, issuer, key.Public(), signer)
	if err != nil {
		return nil, fmt.Errorf("creating %q: %w", tmpl.Subject.CommonName, err)
	}

	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parsing %q: %w", tmpl.Subject.CommonName, err)
	}

	return &corpusCert{
		cert: cert,
		key:  key,
		pem:  pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
	}, nil
}

func pkcs8PEM(key any) []byte {
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		panic(err)
	}

	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
}

func leafTemplate(serial int64, names ...string) *x509.Certificate {
	t := &x509.Certificate{
		SerialNumber: big.NewInt(serial),
		Subject:      pkix.Name{CommonName: "leaf"},
		NotBefore:    time.Date(2020, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:     time.Date(2045, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	for _, n := range names {
		if ip := net.ParseIP(n); ip != nil {
			t.IPAddresses = append(t.IPAddresses, ip)
		} else {
			t.DNSNames = append(t.DNSNames, n)
		}
	}

	return t
}

func caTemplate(name string) *x509.Certificate {
	return &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: name, Organization: []string{"Org"}},
		NotBefore:             time.Date(2019, 1, 1, 0, 0, 0, 0, time.UTC),
		NotAfter:              time.Date(2060, 1, 1, 0, 0, 0, 0, time.UTC),
		KeyUsage:              x509.KeyUsageCertSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
}

// runTLSCorpus returns certificates and keys of all the kinds the validation
// tells apart.
func runTLSCorpus() (cases []tlsCase, err error) {
	add := func(name string, cert, key, root []byte, serverName string) {
		cases = append(cases, tlsCase{name, cert, key, root, serverName})
	}
	join := func(parts ...[]byte) (out []byte) {
		for _, p := range parts {
			out = append(out, p...)
		}

		return out
	}
	must := func(c *corpusCert, e error) *corpusCert {
		if e != nil && err == nil {
			err = e
		}

		return c
	}

	names := []string{"example.org", "*.example.org", "127.0.0.1", "::1"}
	for _, kind := range []string{
		"p224", "p256", "p384", "p521", "rsa", "rsa1024", "rsa3p", "ed25519",
		"mldsa44", "mldsa65", "mldsa87",
	} {
		c := must(makeCorpusCert(kind, leafTemplate(1, names...), nil))
		if err != nil {
			return nil, err
		}

		key := pkcs8PEM(c.key)
		add(kind+"/self", c.pem, key, c.pem, "example.org")
		add(kind+"/untrusted", c.pem, key, nil, "")

		switch k := c.key.(type) {
		case *rsa.PrivateKey:
			der := x509.MarshalPKCS1PrivateKey(k)
			add(kind+"/pkcs1", c.pem, pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: der}), c.pem, "a.example.org")
		case *ecdsa.PrivateKey:
			der, mErr := x509.MarshalECPrivateKey(k)
			if mErr != nil {
				return nil, mErr
			}
			add(kind+"/sec1", c.pem, pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der}), c.pem, "127.0.0.1")
		}

		root := must(makeCorpusCert(kind, caTemplate("root "+kind), nil))
		leaf := must(makeCorpusCert("p256", leafTemplate(2, "leaf.test"), root))
		if err != nil {
			return nil, err
		}
		add(kind+"/signed", leaf.pem, pkcs8PEM(leaf.key), root.pem, "leaf.test")
		add(kind+"/signed-wrong-root", leaf.pem, pkcs8PEM(leaf.key), c.pem, "leaf.test")
	}

	x, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}

	root := must(makeCorpusCert("rsa", caTemplate("Root CA"), nil))
	inter := must(makeCorpusCert("p384", caTemplate("Inter CA"), root))
	leaf := must(makeCorpusCert("p256", leafTemplate(3, names...), inter))
	other := must(makeCorpusCert("p256", leafTemplate(4, "other.test"), inter))
	if err != nil {
		return nil, err
	}

	key := pkcs8PEM(leaf.key)
	chain := join(leaf.pem, inter.pem)
	add("chain/ok", chain, key, root.pem, "a.example.org")
	add("chain/no-intermediate", leaf.pem, key, root.pem, "example.org")
	add("chain/no-root", chain, key, nil, "example.org")
	add("chain/root-included", join(leaf.pem, inter.pem, root.pem), key, root.pem, "")
	add("chain/key-first", join(key, chain), join(chain, key), root.pem, "")
	add("chain/bad-name", chain, key, root.pem, "nope.test")
	add("chain/bad-ip", chain, key, root.pem, "10.0.0.1")
	add("chain/bracket-ip", chain, key, root.pem, "[::1]")
	add("chain/trailing-dot", chain, key, root.pem, "Example.ORG.")
	add("chain/mismatch", chain, pkcs8PEM(other.key), root.pem, "")
	add("chain/type-mismatch", chain, pkcs8PEM(root.key), root.pem, "")
	add("chain/x25519", chain, pkcs8PEM(x), root.pem, "")
	add("cert-only", chain, nil, root.pem, "")
	add("key-only", nil, key, root.pem, "")
	add("empty", nil, nil, nil, "")
	add("garbage", []byte("garbage"), []byte("garbage"), nil, "")
	add("swapped", key, leaf.pem, nil, "")
	add("key-is-cert", leaf.pem, leaf.pem, nil, "")

	// Variations of the leaf under one authority.
	variant := func(name, serverName string, edit func(t *x509.Certificate)) {
		t := leafTemplate(5, "v.test")
		edit(t)
		c := must(makeCorpusCert("p256", t, root))
		if err == nil {
			add("leaf/"+name, c.pem, pkcs8PEM(c.key), root.pem, serverName)
		}
	}
	variant("expired", "v.test", func(t *x509.Certificate) { t.NotAfter = time.Date(2021, 1, 1, 0, 0, 0, 0, time.UTC) })
	variant("future", "", func(t *x509.Certificate) {
		t.NotBefore = time.Date(2055, 1, 2, 3, 4, 5, 0, time.UTC)
		t.NotAfter = time.Date(2056, 1, 1, 0, 0, 0, 0, time.UTC)
	})
	variant("cn-only", "leaf", func(t *x509.Certificate) { t.DNSNames = nil })
	variant("no-names", "x.test", func(t *x509.Certificate) { t.DNSNames = nil; t.Subject = pkix.Name{} })
	variant("ip-name-in-dns", "", func(t *x509.Certificate) { t.DNSNames = []string{"192.0.2.1"} })
	variant("client-eku", "v.test", func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth} })
	variant("any-eku", "v.test", func(t *x509.Certificate) { t.ExtKeyUsage = []x509.ExtKeyUsage{x509.ExtKeyUsageAny} })
	variant("pss", "v.test", func(t *x509.Certificate) { t.SignatureAlgorithm = x509.SHA256WithRSAPSS })
	variant("pss512", "v.test", func(t *x509.Certificate) { t.SignatureAlgorithm = x509.SHA512WithRSAPSS })
	variant("sha384", "v.test", func(t *x509.Certificate) { t.SignatureAlgorithm = x509.SHA384WithRSA })
	variant("critical-unknown", "v.test", func(t *x509.Certificate) {
		t.ExtraExtensions = []pkix.Extension{{Id: asn1.ObjectIdentifier{1, 2, 3, 4}, Critical: true, Value: []byte{5, 0}}}
	})
	variant("names", "", func(t *x509.Certificate) {
		u, _ := url.Parse("https://v.test/path")
		t.URIs = []*url.URL{u}
		t.EmailAddresses = []string{"a@v.test"}
		t.Subject = pkix.Name{
			CommonName:         " #x, y+z \"q\" <a>; \\ ",
			SerialNumber:       "42",
			Country:            []string{"ID"},
			Province:           []string{"P"},
			Locality:           []string{"L"},
			StreetAddress:      []string{"S"},
			PostalCode:         []string{"1"},
			Organization:       []string{"a", "b"},
			OrganizationalUnit: []string{"é*&"},
			ExtraNames: []pkix.AttributeTypeAndValue{
				{Type: asn1.ObjectIdentifier{1, 2, 840, 113549, 1, 9, 1}, Value: "#mail@v.test"},
				{Type: asn1.ObjectIdentifier{1, 2, 3}, Value: 5},
				{Type: asn1.ObjectIdentifier{2, 5, 4, 42}, Value: "given"},
			},
		}
	})

	// Name constraints and path length.
	constrained := caTemplate("Constrained")
	constrained.PermittedDNSDomains = []string{"ok.test"}
	constrained.ExcludedDNSDomains = []string{"bad.ok.test"}
	_, permitted, _ := net.ParseCIDR("10.0.0.0/8")
	constrained.PermittedIPRanges = []*net.IPNet{permitted}
	mid := must(makeCorpusCert("p256", constrained, root))
	for _, n := range []string{"ok.test", "a.ok.test", "bad.ok.test", "*.ok.test", "no.test", "10.1.2.3", "11.1.2.3"} {
		c := must(makeCorpusCert("p256", leafTemplate(6, n), mid))
		if err != nil {
			return nil, err
		}
		add("constraint/"+n, join(c.pem, mid.pem), pkcs8PEM(c.key), root.pem, "")
	}

	short := caTemplate("Short")
	short.MaxPathLen, short.MaxPathLenZero = 0, true
	top := must(makeCorpusCert("p256", short, nil))
	sub := must(makeCorpusCert("p256", caTemplate("Sub"), top))
	deep := must(makeCorpusCert("p256", leafTemplate(8, "d.test"), sub))
	notCA := must(makeCorpusCert("p256", leafTemplate(9, "n.test"), root))
	under := must(makeCorpusCert("p256", leafTemplate(10, "u.test"), notCA))
	noSign := caTemplate("NoSign")
	noSign.KeyUsage = x509.KeyUsageDigitalSignature
	ns := must(makeCorpusCert("p256", noSign, root))
	nsLeaf := must(makeCorpusCert("p256", leafTemplate(11, "s.test"), ns))
	if err != nil {
		return nil, err
	}
	add("path/too-long", join(deep.pem, sub.pem), pkcs8PEM(deep.key), top.pem, "")
	add("path/not-ca", join(under.pem, notCA.pem), pkcs8PEM(under.key), root.pem, "")
	add("path/no-cert-sign", join(nsLeaf.pem, ns.pem), pkcs8PEM(nsLeaf.key), root.pem, "")

	return cases, err
}
