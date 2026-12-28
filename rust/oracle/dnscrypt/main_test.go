package main

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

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
