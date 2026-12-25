package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"net/http"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
)

// timeout is short because everything runs on loopback.  A one-sided timeout is
// asked again before it counts, see [exchangeBoth].
const timeout = 500 * time.Millisecond

// client sends one packet and returns the raw answer.
type client interface {
	exchange(raw []byte) (resp []byte, err error)
}

type udpClient struct {
	addr string
	conn net.Conn
	buf  [65535]byte
}

func (c *udpClient) exchange(raw []byte) (resp []byte, err error) {
	if c.conn == nil {
		c.conn, err = net.Dial("udp", c.addr)
		if err != nil {
			return nil, err
		}
	}
	_, err = c.conn.Write(raw)
	if err != nil {
		return nil, err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(timeout))
	for {
		n, rerr := c.conn.Read(c.buf[:])
		if rerr != nil {
			_ = c.conn.Close()
			c.conn = nil

			return nil, fmt.Errorf("udp: no answer")
		}
		// Skip late answers to earlier packets.
		if n >= 2 && len(raw) >= 2 && !bytes.Equal(c.buf[:2], raw[:2]) {
			continue
		}

		return append([]byte(nil), c.buf[:n]...), nil
	}
}

// streamClient is a TCP or TLS client that reuses its connection.
type streamClient struct {
	addr string
	tls  *tls.Config
	conn net.Conn
}

func (c *streamClient) exchange(raw []byte) (resp []byte, err error) {
	fresh := c.conn == nil
	resp, err = c.try(raw)
	if err != nil && !fresh {
		resp, err = c.try(raw)
	}

	return resp, err
}

func (c *streamClient) try(raw []byte) (resp []byte, err error) {
	defer func() {
		if err != nil && c.conn != nil {
			_ = c.conn.Close()
			c.conn = nil
			err = fmt.Errorf("stream: no answer")
		}
	}()
	if c.conn == nil {
		c.conn, err = net.DialTimeout("tcp", c.addr, timeout)
		if err != nil {
			return nil, err
		}
		if c.tls != nil {
			c.conn = tls.Client(c.conn, c.tls)
		}
	}
	_ = c.conn.SetDeadline(time.Now().Add(timeout))
	b := binary.BigEndian.AppendUint16(nil, uint16(len(raw)))
	if _, err = c.conn.Write(append(b, raw...)); err != nil {
		return nil, err
	}
	var l [2]byte
	if _, err = io.ReadFull(c.conn, l[:]); err != nil {
		return nil, err
	}
	resp = make([]byte, binary.BigEndian.Uint16(l[:]))
	_, err = io.ReadFull(c.conn, resp)

	return resp, err
}

type dohClient struct {
	url  string
	http *http.Client
	n    int
}

func (c *dohClient) exchange(raw []byte) (resp []byte, err error) {
	var req *http.Request
	if c.n++; c.n%2 == 0 {
		req, err = http.NewRequest(http.MethodGet, c.url+"?dns="+base64.RawURLEncoding.EncodeToString(raw), nil)
	} else {
		req, err = http.NewRequest(http.MethodPost, c.url, bytes.NewReader(raw))
		req.Header.Set("Content-Type", "application/dns-message")
	}
	if err != nil {
		return nil, err
	}
	r, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh: no answer")
	}
	defer func() { _ = r.Body.Close() }()
	b, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, err
	}
	if r.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("doh: status %d ct %q body %q", r.StatusCode, r.Header.Get("Content-Type"), b)
	}

	return b, nil
}

// upsClient uses dnsproxy's own client for QUIC, HTTP/3, and DNSCrypt.
type upsClient struct{ u upstream.Upstream }

func (c *upsClient) exchange(raw []byte) (resp []byte, err error) {
	m := new(dns.Msg)
	if err = m.Unpack(raw); err != nil {
		return nil, fmt.Errorf("client cannot parse query")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*timeout)
	defer cancel()
	r, err := c.u.Exchange(ctx, m)
	if err != nil {
		return nil, fmt.Errorf("ups: no answer")
	}
	r.Compress = true

	return r.Pack()
}

func newClient(proto string, s *server) (c client) {
	tc := &tls.Config{InsecureSkipVerify: true, ServerName: "dns.example.com"}
	ups := func(addr string, v ...upstream.HTTPVersion) client {
		u, err := upstream.AddressToUpstream(addr, &upstream.Options{
			InsecureSkipVerify: true, Timeout: timeout, HTTPVersions: v, Logger: discard,
		})
		if err != nil {
			panic(err)
		}

		return &upsClient{u}
	}
	switch proto {
	case "udp":
		return &udpClient{addr: s.addr("DNS")}
	case "tcp":
		return &streamClient{addr: s.addr("DNS")}
	case "dot":
		return &streamClient{addr: s.addr("DOT"), tls: tc}
	case "doh":
		return &dohClient{url: "https://" + s.addr("HTTPS") + "/dns-query", http: &http.Client{
			Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tc, ForceAttemptHTTP2: true},
		}}
	case "doh1":
		return &dohClient{url: "https://" + s.addr("HTTPS") + "/dns-query/cli-1", http: &http.Client{
			Timeout: timeout, Transport: &http.Transport{TLSClientConfig: tc},
		}}
	case "doh3":
		return ups("h3://"+s.addr("HTTPS")+"/dns-query", upstream.HTTPVersion3)
	case "doq":
		return ups("quic://" + s.addr("DOT"))
	case "dnscrypt":
		return ups(s.stamp)
	default:
		panic("bad proto " + proto)
	}
}
