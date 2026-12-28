// Command dnscrypt runs the DNSCrypt and DNS stamp oracles on JSON lines.
package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"strings"
	"time"

	"github.com/AdguardTeam/dnscrypt"
	"github.com/ameshkov/dnsstamps"
	"github.com/miekg/dns"
)

const provider = "2.dnscrypt-cert.example.test"

var logger = slog.New(slog.DiscardHandler)

type request struct {
	Op           string   `json:"op"`
	Stamp        string   `json:"stamp"`
	Address      string   `json:"address"`
	Provider     string   `json:"provider"`
	Key          string   `json:"key"`
	Hashes       []string `json:"hashes"`
	Path         string   `json:"path"`
	Properties   uint64   `json:"properties"`
	Protocol     uint8    `json:"protocol"`
	Construction uint16   `json:"construction"`
	Transport    string   `json:"transport"`
	DNS          string   `json:"dns"`
	Certificate  string   `json:"certificate"`
	UDPSize      int      `json:"udp_size"`
	Secret       string   `json:"secret"`
	BindAddress  string   `json:"bind_address"`
}

type response struct {
	OK  any    `json:"ok,omitempty"`
	Err string `json:"err,omitempty"`
}

type fixture struct {
	Address     string `json:"address"`
	Stamp       string `json:"stamp"`
	Provider    string `json:"provider"`
	Certificate string `json:"certificate"`
	Key         string `json:"key"`
}

func encodeStamp(req request) (string, error) {
	if req.Protocol > uint8(dnsstamps.StampProtoTypeDoQ) {
		return "", errors.New("unsupported stamp version or protocol")
	}
	key, err := hex.DecodeString(req.Key)
	if err != nil {
		return "", err
	}
	hashes := make([][]byte, 0, len(req.Hashes))
	for _, h := range req.Hashes {
		b, err := hex.DecodeString(h)
		if err != nil {
			return "", err
		}
		hashes = append(hashes, b)
	}
	stamp := dnsstamps.ServerStamp{
		ServerAddrStr: req.Address,
		ServerPk:      key,
		ProviderName:  req.Provider,
		Path:          req.Path,
		Hashes:        hashes,
		Props:         dnsstamps.ServerInformalProperties(req.Properties),
		Proto:         dnsstamps.StampProtoType(req.Protocol),
	}

	return stamp.String(), nil
}

func parseStamp(s string) (any, error) {
	stamp, err := dnsstamps.NewServerStampFromString(s)
	if err != nil {
		return nil, err
	}
	hashes := make([]string, 0, len(stamp.Hashes))
	for _, h := range stamp.Hashes {
		hashes = append(hashes, hex.EncodeToString(h))
	}

	return map[string]any{
		"address":    hex.EncodeToString([]byte(stamp.ServerAddrStr)),
		"provider":   hex.EncodeToString([]byte(stamp.ProviderName)),
		"key":        hex.EncodeToString(stamp.ServerPk),
		"hashes":     hashes,
		"path":       hex.EncodeToString([]byte(stamp.Path)),
		"protocol":   stamp.Proto,
		"properties": stamp.Props,
		"encoded":    stamp.String(),
	}, nil
}

func parseCertificate(raw string) (string, error) {
	b, err := hex.DecodeString(raw)
	if err != nil {
		return "", err
	}
	c := &dnscrypt.Certificate{}
	if err = c.UnmarshalBinary(b); err != nil {
		return "", err
	}
	out, err := c.MarshalBinary()
	if err != nil {
		return "", err
	}

	return hex.EncodeToString(out), nil
}

func makeFixture(construction uint16) (rc dnscrypt.ResolverConfig, cert *dnscrypt.Certificate, err error) {
	// A synthetic fixture key is reused only for local interoperability tests.
	var seed [ed25519.SeedSize]byte
	for i := range seed {
		seed[i] = byte(i + 1)
	}
	rc, err = dnscrypt.GenerateResolverConfig(provider, ed25519.NewKeyFromSeed(seed[:]), time.Hour)
	if err != nil {
		return rc, nil, err
	}
	rc.ESVersion = dnscrypt.CryptoConstruction(construction)
	cert, err = rc.NewCert()

	return rc, cert, err
}

func startServer(
	ctx context.Context,
	transport string,
	cert *dnscrypt.Certificate,
) (srv *dnscrypt.Server, err error) {
	return startServerAt(ctx, transport, cert, netip.MustParseAddrPort("127.0.0.1:0"))
}

func startServerAt(
	ctx context.Context,
	transport string,
	cert *dnscrypt.Certificate,
	addr netip.AddrPort,
) (srv *dnscrypt.Server, err error) {
	proto, err := dnscrypt.ProtoFromString(transport)
	if err != nil {
		return nil, err
	}
	srv, err = dnscrypt.NewServer(&dnscrypt.ServerConfig{
		Logger:       logger,
		ProviderName: provider,
		ResolverCert: cert,
		Addr:         addr,
		Proto:        proto,
		Handler:      dnscrypt.HandlerFunc(serveDNS),
	})
	if err != nil {
		return nil, err
	}

	return srv, srv.Start(ctx)
}

// startShared serves with the certificate and resolver key of the caller, so
// that one hostile packet can be sent to both implementations.
func startShared(ctx context.Context, req request) (addr string, srv *dnscrypt.Server, err error) {
	raw, err := hex.DecodeString(req.Certificate)
	if err != nil {
		return "", nil, err
	}
	cert := &dnscrypt.Certificate{}
	if err = cert.UnmarshalBinary(raw); err != nil {
		return "", nil, err
	}
	secret, err := hex.DecodeString(req.Secret)
	if err != nil {
		return "", nil, err
	}
	copy(cert.ResolverSk[:], secret)
	bindAddr := netip.MustParseAddrPort("127.0.0.1:0")
	if req.BindAddress != "" {
		bindAddr, err = netip.ParseAddrPort(req.BindAddress)
		if err != nil {
			return "", nil, err
		}
		isLoopback := bindAddr.Addr().IsLoopback() &&
			(bindAddr.Port() == 0 || bindAddr.Port() >= 1024)
		isIsolatedIPv6Wildcard := bindAddr.Addr() == netip.IPv6Unspecified() &&
			bindAddr.Port() == 0 && loopbackOnlyNetwork()
		if !isLoopback && !isIsolatedIPv6Wildcard {
			return "", nil, errors.New(
				"oracle requires loopback addresses and high ports; IPv6 wildcard requires a loopback-only network",
			)
		}
	}
	srv, err = startServerAt(ctx, req.Transport, cert, bindAddr)
	if err != nil {
		return "", nil, err
	}

	return srv.LocalAddr().String(), srv, nil
}

// loopbackOnlyNetwork reports whether only the up loopback interface exists.
// This confines the IPv6 wildcard test bind to its isolated network namespace.
func loopbackOnlyNetwork() bool {
	ifaces, err := net.Interfaces()
	if err != nil || len(ifaces) != 1 {
		return false
	}

	iface := ifaces[0]
	return iface.Name == "lo" &&
		iface.Flags&net.FlagLoopback != 0 && iface.Flags&net.FlagUp != 0
}

func startFixture(ctx context.Context, req request) (f fixture, srv *dnscrypt.Server, err error) {
	rc, cert, err := makeFixture(req.Construction)
	if err != nil {
		return f, nil, err
	}
	srv, err = startServer(ctx, req.Transport, cert)
	if err != nil {
		return f, nil, err
	}
	f.Address = srv.LocalAddr().String()
	f.Provider = provider
	f.Key = strings.ToLower(rc.PublicKey)
	stamp, err := rc.CreateStamp(f.Address)
	if err != nil {
		return f, srv, err
	}
	f.Stamp = stamp.String()
	encoded, err := cert.MarshalBinary()
	f.Certificate = hex.EncodeToString(encoded)

	return f, srv, err
}

func serveDNS(ctx context.Context, w dnscrypt.ResponseWriter, q *dns.Msg) error {
	res := new(dns.Msg).SetReply(q)
	res.RecursionAvailable = true
	name := q.Question[0].Name
	if name == "fail.example.test." {
		return errors.New("fixture handler failed")
	}
	if name == "drop.example.test." {
		return nil
	}
	count := 1
	if name == "many.example.test." {
		count = 48
	}
	for i := range count {
		res.Answer = append(res.Answer, &dns.A{
			Hdr: dns.RR_Header{Name: name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.IPv4(192, 0, 2, byte(i+1)),
		})
	}

	return w.WriteMsg(ctx, res)
}

func query(ctx context.Context, req request) (string, error) {
	stamp, err := dnsstamps.NewServerStampFromString(req.Stamp)
	if err != nil {
		return "", err
	}
	address, err := netip.ParseAddrPort(stamp.ServerAddrStr)
	if err != nil || address.Addr() != netip.AddrFrom4([4]byte{127, 0, 0, 1}) || address.Port() < 1024 {
		return "", errors.New("oracle requires 127.0.0.1 and a high port")
	}
	proto, err := dnscrypt.ProtoFromString(req.Transport)
	if err != nil {
		return "", err
	}
	dnsWire, err := hex.DecodeString(req.DNS)
	if err != nil {
		return "", err
	}
	msg := new(dns.Msg)
	if err = msg.Unpack(dnsWire); err != nil {
		return "", err
	}
	ctx, cancel := context.WithTimeout(ctx, time.Second)
	defer cancel()
	var reply *dns.Msg
	if req.Op == "plain_query" {
		client := &dns.Client{Net: req.Transport}
		reply, _, err = client.ExchangeContext(ctx, msg, address.String())
	} else {
		client := dnscrypt.NewClient(&dnscrypt.ClientConfig{Logger: logger, Proto: proto, UDPSize: req.UDPSize})
		var info *dnscrypt.ResolverInfo
		info, err = client.DialContext(ctx, req.Stamp)
		if err == nil {
			reply, err = client.ExchangeContext(ctx, msg, info)
		}
	}
	if err != nil {
		return "", err
	}
	return answerWire(reply)
}

func answerWire(reply *dns.Msg) (string, error) {
	b, err := reply.Pack()
	return hex.EncodeToString(b), err
}

func main() {
	ctx := context.Background()
	var servers []*dnscrypt.Server
	defer func() {
		for _, srv := range servers {
			shutdown, cancel := context.WithTimeout(ctx, time.Second)
			_ = srv.Shutdown(shutdown)
			cancel()
		}
	}()

	scan := bufio.NewScanner(os.Stdin)
	scan.Buffer(make([]byte, 65536), 1<<20)
	enc := json.NewEncoder(os.Stdout)
	for scan.Scan() {
		var req request
		var value any
		err := json.Unmarshal(scan.Bytes(), &req)
		if err == nil {
			switch req.Op {
			case "encode_stamp":
				value, err = encodeStamp(req)
			case "parse_stamp":
				value, err = parseStamp(req.Stamp)
			case "parse_certificate":
				value, err = parseCertificate(req.Certificate)
			case "query", "plain_query":
				value, err = query(ctx, req)
			case "serve_shared":
				var srv *dnscrypt.Server
				value, srv, err = startShared(ctx, req)
				if srv != nil {
					servers = append(servers, srv)
				}
			case "serve":
				var srv *dnscrypt.Server
				value, srv, err = startFixture(ctx, req)
				if srv != nil {
					servers = append(servers, srv)
				}
			default:
				err = fmt.Errorf("unknown operation %q", req.Op)
			}
		}
		res := response{OK: value}
		if err != nil {
			res = response{Err: err.Error()}
		}
		if err = enc.Encode(res); err != nil {
			fmt.Fprintln(os.Stderr, err)
			return
		}
	}
	if err := scan.Err(); err != nil {
		fmt.Fprintln(os.Stderr, err)
	}
}
