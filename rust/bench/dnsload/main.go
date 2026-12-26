// Command dnsload is a closed-loop DNS load generator and a stub upstream.  It
// packs queries by hand and checks answers without a full parse, so that the
// generator takes little CPU time from the server under test.
package main

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"encoding/binary"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"
)

// result is the JSON document that a load run prints.
type result struct {
	QPS   float64 `json:"qps"`
	P50   float64 `json:"p50_us"`
	P95   float64 `json:"p95_us"`
	P99   float64 `json:"p99_us"`
	P999  float64 `json:"p999_us"`
	Count int     `json:"count"`
	Bad   int     `json:"bad"`
}

func main() {
	stub := flag.String("stub", "", "run a stub upstream on this address")
	target := flag.String("target", "", "server address")
	proto := flag.String("proto", "udp", "udp, tcp, dot, or doh")
	kind := flag.String("kind", "hit", "hit, miss, block, or mixed")
	names := flag.String("names", "", "file with blocked names, one per line")
	conc := flag.Int("c", 32, "clients")
	dur := flag.Duration("d", 2*time.Second, "duration")
	once := flag.Int("once", 0, "ask the first N blocked names once each and exit")
	flag.Parse()

	if *stub != "" {
		runStub(*stub)

		return
	}

	var blocked []string
	if *names != "" {
		data, err := os.ReadFile(*names)
		check(err)
		blocked = strings.Fields(string(data))
	}

	run(*target, *proto, *kind, blocked, *conc, *dur, *once)
}

// run starts the clients and prints the merged result.
func run(target, proto, kind string, blocked []string, conc int, dur time.Duration, once int) {
	var (
		mu  sync.Mutex
		all []time.Duration
		bad int
		wg  sync.WaitGroup
	)
	salt := rand.Uint32()
	start := make(chan struct{})
	ready := sync.WaitGroup{}
	ready.Add(conc)
	for i := range conc {
		wg.Go(func() {
			c, err := dial(proto, target)
			check(err)
			rnd := rand.New(rand.NewPCG(uint64(i), 1))
			lat := make([]time.Duration, 0, 1<<16)
			q := make([]byte, 0, 300)
			fails := 0
			ready.Done()
			<-start

			end := time.Now().Add(dur)
			for n := 0; ; n++ {
				k := kind
				if once > 0 {
					if n*conc+i >= once {
						break
					}
				} else if !time.Now().Before(end) {
					break
				}
				if k == "mixed" {
					switch p := rnd.IntN(100); {
					case p < 65:
						k = "hit"
					case p < 85:
						k = "block"
					default:
						k = "miss"
					}
				}

				var name string
				switch k {
				case "hit":
					name = fmt.Sprintf("h%d.example.com", rnd.IntN(200))
				case "miss":
					name = fmt.Sprintf("m%d-%d-%d.example.net", i, n, salt)
				case "block":
					if once > 0 {
						name = blocked[n*conc+i]
					} else {
						name = blocked[rnd.IntN(len(blocked))]
					}
				}

				id := uint16(rnd.Uint32())
				if proto == "doh" {
					id = 0
				}
				q = pack(q[:0], id, name)
				t := time.Now()
				ans, err := c.exchange(q)
				el := time.Since(t)
				if err != nil || !good(ans, id) {
					fails++

					continue
				}
				lat = append(lat, el)
			}

			mu.Lock()
			defer mu.Unlock()
			all = append(all, lat...)
			bad += fails
		})
	}
	ready.Wait()
	t := time.Now()
	close(start)
	wg.Wait()
	took := time.Since(t)

	slices.Sort(all)
	res := result{Count: len(all), Bad: bad, QPS: float64(len(all)) / took.Seconds()}
	if len(all) > 0 {
		at := func(p float64) float64 {
			return float64(all[int(p*float64(len(all)-1))].Nanoseconds()) / 1000
		}
		res.P50, res.P95, res.P99, res.P999 = at(.5), at(.95), at(.99), at(.999)
	}
	check(json.NewEncoder(os.Stdout).Encode(res))
}

// client sends one query at a time.
type client interface {
	exchange(q []byte) (ans []byte, err error)
}

// dial connects one client.
func dial(proto, target string) (c client, err error) {
	conf := &tls.Config{InsecureSkipVerify: true}
	switch proto {
	case "udp":
		var conn net.Conn
		conn, err = net.Dial("udp", target)

		return &udpClient{conn: conn, buf: make([]byte, 4096)}, err
	case "tcp", "dot":
		var conn net.Conn
		if proto == "tcp" {
			conn, err = net.Dial("tcp", target)
		} else {
			conn, err = tls.Dial("tcp", target, conf)
		}

		return &streamClient{conn: conn, r: bufio.NewReader(conn), buf: make([]byte, 4096)}, err
	case "doh":
		tr := &http.Transport{TLSClientConfig: conf, ForceAttemptHTTP2: true}
		h := &dohClient{c: &http.Client{Transport: tr, Timeout: 2 * time.Second}}
		h.url = "https://" + target + "/dns-query"
		// Open the connection before the clock starts.
		_, err = h.exchange(pack(nil, 0, "h0.example.com"))

		return h, err
	default:
		return nil, fmt.Errorf("bad protocol %q", proto)
	}
}

type udpClient struct {
	conn net.Conn
	buf  []byte
}

func (c *udpClient) exchange(q []byte) (ans []byte, err error) {
	if _, err = c.conn.Write(q); err != nil {
		return nil, err
	}
	_ = c.conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	for {
		n, rErr := c.conn.Read(c.buf)
		if rErr != nil {
			return nil, rErr
		}
		// Skip late answers to earlier queries.
		if n >= 2 && c.buf[0] == q[0] && c.buf[1] == q[1] {
			return c.buf[:n], nil
		}
	}
}

type streamClient struct {
	conn net.Conn
	r    *bufio.Reader
	buf  []byte
}

func (c *streamClient) exchange(q []byte) (ans []byte, err error) {
	out := binary.BigEndian.AppendUint16(make([]byte, 0, len(q)+2), uint16(len(q)))
	_ = c.conn.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err = c.conn.Write(append(out, q...)); err != nil {
		return nil, err
	}
	if _, err = io.ReadFull(c.r, c.buf[:2]); err != nil {
		return nil, err
	}
	n := int(binary.BigEndian.Uint16(c.buf))
	if n > len(c.buf) {
		return nil, errors.New("answer too long")
	}
	_, err = io.ReadFull(c.r, c.buf[:n])

	return c.buf[:n], err
}

type dohClient struct {
	c   *http.Client
	url string
}

func (c *dohClient) exchange(q []byte) (ans []byte, err error) {
	resp, err := c.c.Post(c.url, "application/dns-message", bytes.NewReader(q))
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	return io.ReadAll(resp.Body)
}

// pack appends an A query for name to b.
func pack(b []byte, id uint16, name string) []byte {
	b = binary.BigEndian.AppendUint16(b, id)
	b = append(b, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0)
	for l := range strings.SplitSeq(name, ".") {
		b = append(b, byte(len(l)))
		b = append(b, l...)
	}

	return append(b, 0, 0, 1, 0, 1)
}

// good reports whether ans is a NOERROR answer to id with at least one record.
func good(ans []byte, id uint16) bool {
	return len(ans) > 12 && binary.BigEndian.Uint16(ans) == id && ans[2]&0x80 != 0 &&
		ans[3]&0xf == 0 && binary.BigEndian.Uint16(ans[6:]) > 0
}

// runStub answers each UDP query with one A record, or with no records for
// other types.
func runStub(addr string) {
	conn, err := net.ListenPacket("udp", addr)
	check(err)
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			buf := make([]byte, 4096)
			for {
				n, from, rErr := conn.ReadFrom(buf)
				if rErr != nil {
					return
				}
				end := 12
				for end < n && buf[end] != 0 {
					end += int(buf[end]) + 1
				}
				end += 5
				if end > n {
					continue
				}
				out := append(buf[:end:end], 0xc0, 12, 0, 1, 0, 1, 0, 0, 14, 16, 0, 4, 192, 0, 2, 1)
				isA := buf[end-3] == 1 && buf[end-4] == 0
				out[2], out[3] = 0x80|out[2]&1, 0x80
				copy(out[4:12], []byte{0, 1, 0, 1, 0, 0, 0, 0})
				if !isA {
					out[7] = 0
					out = out[:end]
				}
				_, _ = conn.WriteTo(out, from)
			}
		})
	}
	wg.Wait()
}

func check(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "dnsload:", err)
		os.Exit(1)
	}
}
