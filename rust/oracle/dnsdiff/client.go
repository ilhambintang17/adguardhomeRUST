package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"time"

	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go"
)

// timeout is short because everything runs on loopback.  A one-sided timeout is
// asked again before it counts, see [exchangeBoth].
const timeout = 500 * time.Millisecond

// client sends one packet and returns the raw answer.
type client interface {
	exchange(raw []byte) (resp []byte, err error)
}

type udpClient struct {
	src     net.IP
	addr    string
	timeout time.Duration
	conn    net.Conn
	buf     [65535]byte
}

func (c *udpClient) exchange(raw []byte) (resp []byte, err error) {
	if c.conn == nil {
		c.conn, err = (&net.Dialer{LocalAddr: &net.UDPAddr{IP: c.src}}).Dial("udp", c.addr)
		if err != nil {
			return nil, err
		}
	}
	_, err = c.conn.Write(raw)
	if err != nil {
		return nil, err
	}
	to := c.timeout
	if to <= 0 {
		to = timeout
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(to))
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
	src     net.IP
	addr    string
	timeout time.Duration
	tls     *tls.Config
	conn    net.Conn
}

func (c *streamClient) to() time.Duration {
	if c.timeout > 0 {
		return c.timeout
	}
	return timeout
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
			err = fmt.Errorf("stream: %s", failure(err))
		}
	}()
	if c.conn == nil {
		c.conn, err = (&net.Dialer{LocalAddr: &net.TCPAddr{IP: c.src}, Timeout: c.to()}).Dial("tcp", c.addr)
		if err != nil {
			return nil, err
		}
		if c.tls != nil {
			c.conn = tls.Client(c.conn, c.tls)
		}
	}
	_ = c.conn.SetDeadline(time.Now().Add(c.to()))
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

// failure tells an open but silent connection from one that the server closed.
func failure(err error) string {
	var appErr *quic.ApplicationError
	var ne net.Error
	switch {
	case errors.As(err, &appErr):
		return fmt.Sprintf("closed with code %d", appErr.ErrorCode)
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, os.ErrDeadlineExceeded),
		errors.As(err, &ne) && ne.Timeout():
		return "no answer"
	default:
		return "closed"
	}
}

type dohClient struct {
	url  string
	http *http.Client
	n    int

	// forwarded adds the headers of a reverse proxy.
	forwarded bool
}

// forwardHeaders are the client addresses that a reverse proxy could add.
var forwardHeaders = [][2]string{
	{}, {"X-Forwarded-For", "203.0.113.7"}, {"X-Forwarded-For", "203.0.113.8, 127.0.0.1"},
	{"X-Real-IP", "203.0.113.7"}, {"CF-Connecting-IP", "2001:db8:77::1"}, {"True-Client-IP", "203.0.113.9"},
	{"X-Forwarded-For", "bad"}, {"X-Forwarded-For", "127.0.0.3"},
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
	if h := forwardHeaders[c.n/2%len(forwardHeaders)]; c.forwarded && h[0] != "" {
		req.Header.Set(h[0], h[1])
	}
	r, err := c.http.Do(req)
	if err != nil {
		return nil, fmt.Errorf("doh: %s", failure(err))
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
		return nil, fmt.Errorf("ups: %s", failure(err))
	}
	r.Compress = true

	return r.Pack()
}

// newClient returns a client that connects from 127.0.0.<src>.
func newClient(proto string, s *server, src byte) (c client) {
	ip := net.IPv4(127, 0, 0, src)
	dial := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: ip}, Timeout: timeout}).DialContext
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
		return &udpClient{src: ip, addr: s.addr("DNS"), timeout: s.opts.Timeout}
	case "tcp":
		return &streamClient{src: ip, addr: s.addr("DNS"), timeout: s.opts.Timeout}
	case "dot":
		return &streamClient{src: ip, addr: s.addr("DOT"), timeout: s.opts.Timeout, tls: tc}
	case "doh":
		return &dohClient{forwarded: s.opts.Forwarded, url: "https://" + s.addr("HTTPS") + "/dns-query", http: &http.Client{
			Timeout: timeout, Transport: &http.Transport{DialContext: dial, TLSClientConfig: tc, ForceAttemptHTTP2: true},
		}}
	case "doh1":
		return &dohClient{forwarded: s.opts.Forwarded, url: "https://" + s.addr("HTTPS") + "/dns-query/cli-1", http: &http.Client{
			Timeout: timeout, Transport: &http.Transport{DialContext: dial, TLSClientConfig: tc},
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

// pipeline writes all packets at once and returns the answers by the low byte
// of their ID.
func (c *streamClient) pipeline(raws [][]byte) (got map[byte][]byte) {
	got = map[byte][]byte{}
	conn, err := (&net.Dialer{LocalAddr: &net.TCPAddr{IP: c.src}, Timeout: timeout}).Dial("tcp", c.addr)
	if err != nil {
		return got
	}
	defer func() { _ = conn.Close() }()
	if c.tls != nil {
		conn = tls.Client(conn, c.tls)
	}
	var out []byte
	for _, raw := range raws {
		out = append(binary.BigEndian.AppendUint16(out, uint16(len(raw))), raw...)
	}
	_ = conn.SetDeadline(time.Now().Add(2 * timeout))
	_, _ = conn.Write(out)
	for len(got) < len(raws) {
		var l [2]byte
		if _, err = io.ReadFull(conn, l[:]); err != nil {
			break
		}
		b := make([]byte, binary.BigEndian.Uint16(l[:]))
		if _, err = io.ReadFull(conn, b); err != nil || len(b) < 2 {
			break
		}
		got[b[1]] = b
	}

	return got
}

// burst sends n queries at once and returns the number of answers.
func (c *udpClient) burst(n int) (got int) {
	conn, err := net.Dial("udp", c.addr)
	if err != nil {
		return 0
	}
	defer func() { _ = conn.Close() }()
	for i := range n {
		m := new(dns.Msg)
		m.SetQuestion("blocked.test.", dns.TypeA)
		m.Id = uint16(i)
		raw, _ := m.Pack()
		_, _ = conn.Write(raw)
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	for {
		if _, err = conn.Read(c.buf[:]); err != nil {
			return got
		}
		got++
	}
}
