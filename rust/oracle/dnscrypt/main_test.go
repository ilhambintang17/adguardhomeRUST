package main

import (
	"context"
	"encoding/binary"
	"encoding/hex"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/dnscrypt"
)

func TestSyntheticCertificateFixedFieldsMatchGoWireOffsets(t *testing.T) {
	const (
		serial    = uint32(1_574_811_744)
		notBefore = uint32(1_574_811_744)
		notAfter  = uint32(1_606_347_744)
	)

	wire := make([]byte, 124)
	copy(wire[:4], "DNSC")
	binary.BigEndian.PutUint16(wire[4:6], uint16(dnscrypt.XSalsa20Poly1305))
	for i := 8; i < 104; i++ {
		wire[i] = byte(i)
	}
	copy(wire[104:112], "test-onl")
	binary.BigEndian.PutUint32(wire[112:116], serial)
	binary.BigEndian.PutUint32(wire[116:120], notBefore)
	binary.BigEndian.PutUint32(wire[120:124], notAfter)

	cert := &dnscrypt.Certificate{}
	if err := cert.UnmarshalBinary(wire); err != nil {
		t.Fatalf("unmarshal synthetic certificate: %v", err)
	}
	if cert.ESVersion != dnscrypt.XSalsa20Poly1305 || cert.Serial != serial ||
		cert.NotBefore != notBefore || cert.NotAfter != notAfter {
		t.Fatalf("decoded fields = (%v, %d, %d, %d)",
			cert.ESVersion, cert.Serial, cert.NotBefore, cert.NotAfter)
	}

	encoded, err := parseCertificate(hex.EncodeToString(wire))
	if err != nil {
		t.Fatalf("oracle parse certificate: %v", err)
	}
	if encoded != hex.EncodeToString(wire) {
		t.Fatalf("oracle round-trip differs from synthetic wire")
	}
}

func TestSharedServerIPv6WildcardBindIsLoopbackOnly(t *testing.T) {
	rc, cert, err := makeFixture(uint16(dnscrypt.XSalsa20Poly1305))
	if err != nil {
		t.Fatalf("make DNSCrypt fixture: %v", err)
	}
	wire, err := cert.MarshalBinary()
	if err != nil {
		t.Fatalf("marshal DNSCrypt certificate: %v", err)
	}
	secret, err := hex.DecodeString(rc.ResolverSk)
	if err != nil {
		t.Fatalf("decode resolver secret: %v", err)
	}

	req := request{
		Transport:   string(dnscrypt.ProtoUDP),
		Certificate: hex.EncodeToString(wire),
		Secret:      hex.EncodeToString(secret),
		BindAddress: "[::]:0",
	}
	if !testLoopbackOnlyNetwork() {
		_, _, err = startShared(context.Background(), req)
		if err == nil || err.Error() != "oracle requires loopback addresses and high ports; IPv6 wildcard requires a loopback-only network" {
			t.Fatalf("wildcard bind outside loopback-only network error = %v", err)
		}
		return
	}

	address, server, err := startShared(context.Background(), req)
	if err != nil {
		t.Fatalf("start isolated IPv6 wildcard DNSCrypt server: %v", err)
	}
	shutdown, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	defer func() {
		if err := server.Shutdown(shutdown); err != nil {
			t.Errorf("shutdown IPv6 loopback DNSCrypt server: %v", err)
		}
	}()

	addr, err := netip.ParseAddrPort(address)
	if err != nil {
		t.Fatalf("parse server address %q: %v", address, err)
	}
	if !addr.Addr().Is6() || !addr.Addr().IsUnspecified() || addr.Port() < 1024 {
		t.Fatalf("server bound outside IPv6 wildcard/high port: %s", addr)
	}
}

func testLoopbackOnlyNetwork() bool {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 {
		return false
	}
	iface := ifaces[0]
	return iface.Name == "lo" && iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0
}
