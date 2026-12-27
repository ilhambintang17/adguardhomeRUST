// Command dnsdiff sends the same DNS packets to two AdGuard Home binaries and
// reports every difference in their answers, query logs, and statistics.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"maps"
	"math"
	"math/rand/v2"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
)

var discard = slog.New(slog.DiscardHandler)

// transient counts the differences that went away when asked again.  Compare it
// with the count of a run of the reference against itself.
var transient atomic.Int64

// persistent counts the real differences.  After a few of them the run stops
// asking again, so that a broken build fails fast.
var persistent atomic.Int64

var verbose = flag.Bool("v", false, "print timings per worker")

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}

// answer is what one server did with one packet.
type answer struct {
	err error
	raw []byte
}

// norm renders a response without its ID.  TTLs are returned separately.
// Owner names lose their case if fold is true: with parallel clients a server
// may answer several equal questions from one upstream answer.
func norm(s *server, b []byte, fold bool) (text string, ttls []uint32) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return fmt.Sprintf("unparsable %x", b[min(2, len(b)):]), nil
	}
	m.Id = 0
	ddr := false
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			ddr = ddr || rr.Header().Rrtype == dns.TypeSVCB
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				if fold {
					h.Name = strings.ToLower(h.Name)
				}
				ttls = append(ttls, h.Ttl)
				h.Ttl = 0
			}
		}
	}
	text = m.String()
	if ddr {
		// Discovery answers hold the ports of the server.
		text = s.hidePorts(text)
	}

	return text, ttls
}

// sameID reports whether a response carries the ID of its query.
func sameID(query, resp []byte) (ok bool) {
	return len(query) >= 2 && len(resp) >= 2 && query[0] == resp[0] && query[1] == resp[1]
}

func (p *pair) compare(raw []byte, a, b answer, wire, fold bool) (diff string) {
	if a.err != nil || b.err != nil {
		if fmt.Sprint(a.err) == fmt.Sprint(b.err) {
			return ""
		}

		return fmt.Sprintf("error A=%v B=%v", a.err, b.err)
	}
	if ia, ib := sameID(raw, a.raw), sameID(raw, b.raw); ia != ib {
		return fmt.Sprintf("response has the ID of the query: A=%t B=%t", ia, ib)
	}
	ta, la := norm(p.a, a.raw, fold)
	tb, lb := norm(p.b, b.raw, fold)
	if ta != tb {
		return fmt.Sprintf("message\n--- A\n%s\n--- B\n%s", ta, tb)
	}
	for i := range la {
		// A cached answer can cross a second boundary between the two asks.
		if d := int64(la[i]) - int64(lb[i]); d > 1 || d < -1 {
			return fmt.Sprintf("ttl %d A=%v B=%v\n%s", i, la, lb, ta)
		}
	}
	if wire && len(a.raw) != len(b.raw) {
		return fmt.Sprintf("wire size A=%d B=%d\n%s", len(a.raw), len(b.raw), ta)
	}

	return ""
}

// pair is a reference and a server under test in one scenario.
type pair struct {
	a, b *server
	name string

	mu    sync.Mutex
	shown int

	diffs atomic.Int64

	// transient counts the differences that went away when asked again.
	transient atomic.Int64

	// silentA and silentB count the packets that only one server left without
	// an answer.  Such a packet is asked again, but it still counts: a server
	// that loses packets must not pass.
	silentA, silentB atomic.Int64
}

func (p *pair) report(what, d string) {
	if d == "" {
		return
	}
	p.diffs.Add(1)
	p.print("DIFF", what, d)
}

func (p *pair) print(kind, what, d string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.shown++; p.shown <= *show {
		fmt.Printf("%s [%s] %s: %.3000s\n", kind, p.name, what, d)
	}
}

var (
	names    = flag.Int("names", 2000, "random name pool")
	seed     = flag.Uint64("seed", 1, "random seed")
	show     = flag.Int("show", 5, "differences to print per scenario")
	slackFor = flag.Float64("slack", 0.0005, "share of queries that may be lost or transient")
)

func main() {
	binA := flag.String("a", "", "reference binary")
	binB := flag.String("b", "", "binary under test")
	scen := flag.String("s", "all", "comma-separated scenarios or all")
	n := flag.Int("n", 20000, "queries per scenario")
	workers := flag.Int("w", 16, "parallel workers")
	protos := flag.String("p", "", "protocols instead of those of the scenario")
	here := flag.String("here", "rust/oracle/dnsdiff", "path of this directory")
	ageddata := flag.String("ageddata", "bin/ageddata", "path of the aged data generator")
	bad := flag.Int("bad", 2000, "malformed packets per scenario")
	api := flag.Bool("api", true, "run the ordered, live, and restart phases")
	base := flag.Int("port", 21000, "first port")
	seq := flag.Int("seq", 1600, "ordered queries before the API comparison")
	par := flag.Int("par", 4, "scenarios to run at once")
	flag.Parse()

	dir := must(filepath.Abs(*here))
	list := strings.Split(*scen, ",")
	if *scen == "all" {
		list = nil
		for _, f := range must(filepath.Glob(dir + "/scenarios/*.yaml")) {
			list = append(list, strings.TrimSuffix(filepath.Base(f), ".yaml"))
		}
	}

	var total atomic.Int64
	var all sync.WaitGroup
	sem := make(chan struct{}, *par)
	for i, sc := range list {
		all.Go(func() {
			sem <- struct{}{}
			defer func() { <-sem }()
			t := time.Now()
			first := *base + i*2*len(portNames)
			p := &pair{
				a:    newServer(*binA, *binA, dir, sc, first),
				b:    newServer(*binB, *binA, dir, sc, first+len(portNames)),
				name: sc,
			}
			if p.a.opts.AgedData {
				p.seedAgedData(*ageddata)
			}
			p.a.start()
			p.b.start()
			if p.a.opts.AgedData {
				p.checkAgedData()
			}
			list := p.a.opts.Protocols
			if len(list) == 0 {
				list = strings.Split(allProtos, ",")
			}
			if *protos != "" {
				list = strings.Split(*protos, ",")
			}

			if p.a.opts.FastestAddr {
				p.checkFastestAddr()
			}
			if *api {
				p.ordered(*seq, *seed+99, list)
				p.compareAPI(true)
			}
			p.parallel(*n, *workers, *seed, list)
			p.malformed(*bad)
			p.pipelined()
			if p.a.opts.Burst {
				p.burst()
			}
			if *api {
				p.live()
				p.restart()
			} else {
				p.stop()
			}
			p.compareRandomness()
			p.a.close()
			p.b.close()

			limit := int64(5 + *slackFor*float64(*n+*bad+*seq))
			lostA, lostB, tr := p.silentA.Load(), p.silentB.Load(), p.transient.Load()
			if lostB > lostA+limit {
				p.report("lost", fmt.Sprintf("answers missing on one side only: A=%d B=%d", lostA, lostB))
			}
			if tr > limit {
				p.report("transient", fmt.Sprintf("%d differences went away when asked again, limit %d", tr, limit))
			}
			d := p.diffs.Load()
			total.Add(d)
			fmt.Printf("scenario %-10s diffs=%d transient=%d lost A=%d B=%d in %s\n",
				sc, d, tr, lostA, lostB, time.Since(t).Round(time.Millisecond))
			if d == 0 {
				_ = os.RemoveAll(p.a.dir)
				_ = os.RemoveAll(p.b.dir)
			} else {
				fmt.Println("  kept", p.a.dir, p.b.dir)
			}
		})
	}
	all.Wait()
	fmt.Println("total diffs", total.Load())
	if total.Load() > 0 {
		os.Exit(1)
	}
}

// ask sends a packet to both servers at the same time.  If only one of them
// answered, it asks again, since a busy machine can cause a timeout.
func (p *pair) ask(ca, cb client, raw []byte) (a, b answer) {
	for range 3 {
		var g sync.WaitGroup
		g.Go(func() { a.raw, a.err = ca.exchange(raw) })
		b.raw, b.err = cb.exchange(raw)
		g.Wait()
		silentA := a.err != nil && strings.HasSuffix(a.err.Error(), "no answer")
		silentB := b.err != nil && strings.HasSuffix(b.err.Error(), "no answer")
		if silentA == silentB {
			break
		} else if silentA {
			p.silentA.Add(1)
		} else {
			p.silentB.Add(1)
		}
	}

	return a, b
}

func onWire(proto string) bool { return proto == "udp" || proto == "tcp" || proto == "dot" }

func describe(raw []byte) string {
	q := new(dns.Msg)
	if err := q.Unpack(raw); err != nil {
		return fmt.Sprintf("packet %x", raw)
	}

	return "query " + q.String()
}

// ordered asks with one worker, protocol by protocol and from several client
// addresses, so that both query logs and both upstreams see the same order.
func (p *pair) ordered(n int, seed uint64, protos []string) {
	r := rand.New(rand.NewPCG(seed, 0))
	p.a.stub.take()
	p.b.stub.take()
	for i, proto := range protos {
		for src := range byte(4) {
			ca, cb := newClient(proto, p.a, src+1), newClient(proto, p.b, src+1)
			limit := n / len(protos) / 4
			if proto == "udp" && slices.Contains(p.a.opts.SilentUDP, src+1) {
				limit = min(limit, 24)
			}
			for j := range limit {
				raw := genQuery(r, *names, &p.a.opts)
				a, b := p.ask(ca, cb, raw)
				d := p.compare(raw, a, b, onWire(proto), false)
				if d != "" {
					p.report(fmt.Sprintf("ordered %s %d.%d.%d", proto, i, src, j), d+"\n"+describe(raw))
				}
			}
		}
	}
	p.compareUpstream(p.a.stub.take(), p.b.stub.take())
}

// compareUpstream compares what both servers asked their upstreams.
func (p *pair) compareUpstream(qa, qb []string) {
	count := map[string]int{}
	for i, q := range qa {
		qa[i] = p.a.hidePorts(q)
		count[qa[i]]++
	}
	for i, q := range qb {
		qb[i] = p.b.hidePorts(q)
		count[qb[i]]--
	}
	var only []string
	for q, c := range count {
		if c != 0 {
			only = append(only, fmt.Sprintf("%+d %s", c, q))
		}
	}
	slices.Sort(only)
	// A cached answer may expire between the two asks.
	if len(only) > 4 {
		p.report("upstream", fmt.Sprintf("queries A=%d B=%d, %d differ (+ is more in A)\n%s",
			len(qa), len(qb), len(only), strings.Join(only[:min(12, len(only))], "\n")))
	} else {
		p.transient.Add(int64(len(only)))
	}
}

// compareRandomness checks that the server under test is as hard to spoof as
// the reference.
func (p *pair) compareRandomness() {
	share := func(s *stub) (ids, ports float64) {
		s.mu.Lock()
		defer s.mu.Unlock()
		if s.udp < 200 {
			return 1, 1
		}
		// The most distinct IDs that random choice is expected to give.
		most := 65536 * (1 - math.Exp(-float64(s.udp)/65536))

		return float64(len(s.ids)) / most, float64(len(s.from)) / float64(min(s.udp, 28000))
	}
	ia, pa := share(p.a.stub)
	ib, pb := share(p.b.stub)
	if ib < ia*0.9 || pb < pa*0.8 {
		p.report("spoofing", fmt.Sprintf("distinct IDs A=%.2f B=%.2f, distinct source ports A=%.2f B=%.2f", ia, ib, pa, pb))
	}
}

func (p *pair) parallel(n, workers int, seed uint64, protos []string) {
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(seed, uint64(w)))
			proto := protos[w%len(protos)]
			src := byte(w/len(protos)%4 + 1)
			ca, cb := newClient(proto, p.a, src), newClient(proto, p.b, src)
			limit := n / workers
			if proto == "udp" && slices.Contains(p.a.opts.SilentUDP, src) {
				limit = min(limit, 24)
			}
			for i := range limit {
				raw := genQuery(r, *names, &p.a.opts)
				a, b := p.ask(ca, cb, raw)
				d := p.compare(raw, a, b, onWire(proto), true)
				if d == "" {
					continue
				}
				what := fmt.Sprintf("%s w%d#%d", proto, w, i)
				first := d
				if p.diffs.Load() < 20 && p.transient.Load() < 200 {
					// The recursion detector and a cache filled by another
					// client make a few answers depend on timing.  Such a
					// difference goes away when asked again, but it counts.
					for range 6 {
						time.Sleep(time.Duration(1050+r.IntN(900)) * time.Millisecond)
						a, b = p.ask(ca, cb, raw)
						if d = p.compare(raw, a, b, onWire(proto), true); d == "" {
							break
						}
					}
				}
				if d == "" {
					p.transient.Add(1)
					p.print("transient", what, first+"\n"+describe(raw))
				} else {
					p.report(what, d+"\n"+describe(raw))
				}
			}
		})
	}
	wg.Wait()
}

// malformed sends broken packets from many clients, since most of them time
// out.
func (p *pair) malformed(n int) {
	const workers = 64
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(*seed+7, uint64(w)))
			proto := []string{"udp", "tcp"}[w%2]
			ca, cb := newClient(proto, p.a, 1), newClient(proto, p.b, 1)
			for range n / workers {
				raw := mutate(r, genQuery(r, *names, &p.a.opts))
				if len(raw) < 2 {
					continue
				}
				a, b := p.ask(ca, cb, raw)
				if d := p.compare(raw, a, b, false, true); d != "" {
					p.report("malformed "+proto, fmt.Sprintf("%s\npacket %x", d, raw))
				}
			}
		})
	}
	wg.Wait()
}

// pipelined sends many queries on one connection before it reads any answer.
func (p *pair) pipelined() {
	for _, proto := range []string{"tcp", "dot"} {
		r := rand.New(rand.NewPCG(*seed, 77))
		var raws [][]byte
		for i := range 30 {
			raw := genQuery(r, *names, &options{})
			raw[0], raw[1] = 1, byte(i)
			raws = append(raws, raw)
		}
		got := [2][]string{}
		for i, s := range []*server{p.a, p.b} {
			c := newClient(proto, s, 1).(*streamClient)
			for id, b := range c.pipeline(raws) {
				text, _ := norm(s, b, true)
				got[i] = append(got[i], fmt.Sprintf("%d %s", id, text))
			}
			slices.Sort(got[i])
		}
		if !slices.Equal(got[0], got[1]) {
			p.report("pipelined "+proto, fmt.Sprintf("answers A=%d B=%d of %d", len(got[0]), len(got[1]), len(raws)))
		}
	}
}

// burst sends more queries than the default rate limit allows in a second.
func (p *pair) burst() {
	// Let the quota that the earlier phases used come back.
	time.Sleep(1500 * time.Millisecond)
	got := [2]int{}
	for i, s := range []*server{p.a, p.b} {
		c := newClient("udp", s, 1).(*udpClient)
		got[i] = c.burst(200)
	}
	if d := got[0] - got[1]; d > 3 || d < -3 {
		p.report("rate limit", fmt.Sprintf("answers to a burst of 200: A=%d B=%d", got[0], got[1]))
	}
}

// stop stops both servers and compares how they exit and what they leave.
func (p *pair) stop() {
	if ea, eb := p.a.stop(), p.b.stop(); ea != eb {
		p.report("shutdown", fmt.Sprintf("A=%s B=%s", ea, eb))
	}
	p.compareConfig()
	p.compareLogFile()
}

// restart starts each binary on the data of the other one.  Both must read what
// the other wrote, and must then write the same again.
func (p *pair) restart() {
	p.stop()
	if p.diffs.Load() > 0 {
		return
	}
	p.a.bin, p.b.bin = p.b.bin, p.a.bin
	defer func() { p.a.bin, p.b.bin = p.b.bin, p.a.bin }()
	p.a.start()
	p.b.start()
	p.name += " swapped"
	p.compareAPI(true)
	p.ordered(200, *seed+5, []string{"tcp"})
	p.compareAPI(false)
	p.stop()
}

func getJSON(s *server, path string) (v any) {
	r, err := http.Get("http://" + s.addr("WEB") + path)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = r.Body.Close() }()
	b := []byte(s.hideAddrs(string(must(io.ReadAll(r.Body)))))
	if json.Unmarshal(b, &v) != nil {
		return string(b)
	}

	return v
}

// strip removes values that depend on time or on the port of the server.
func strip(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range []string{"time", "elapsedMs", "oldest", "avg_processing_time", "top_upstreams_avg_time", "start_time", "http_port", "dns_port", "last_updated"} {
			delete(v, k)
		}
		for k, x := range v {
			v[k] = strip(x)
			// Ties in the top lists and runtime clients have no defined order.
			if l, ok := x.([]any); ok && (strings.HasPrefix(k, "top_") || k == "auto_clients") {
				if k != "auto_clients" {
					l = dropTies(l)
				}
				v[k] = l
				slices.SortFunc(l, func(a, b any) int { return strings.Compare(fmt.Sprint(a), fmt.Sprint(b)) })
			}
		}
	case []any:
		for i, x := range v {
			// The TTL of a cached answer can cross a second boundary.
			if m, ok := x.(map[string]any); ok && m["ttl"] != nil && m["type"] != nil {
				delete(m, "ttl")
			}
			v[i] = strip(x)
		}
	}

	return v
}

// dropTies removes the entries that share the lowest count of a full top list:
// which of them made the cut is random.
func dropTies(l []any) (res []any) {
	if len(l) < 100 {
		return l
	}
	val := func(e any) (f float64) {
		for _, x := range e.(map[string]any) {
			f, _ = x.(float64)
		}

		return f
	}
	least := val(l[0])
	for _, e := range l {
		least = min(least, val(e))
	}

	return slices.DeleteFunc(l, func(e any) bool { return val(e) == least })
}

// compareAPI compares the read-only API.  tops is false if the top lists of the
// statistics cannot be equal: the original keeps only 100 entries of each on
// disk, chosen at random among ties, so counts drift apart after a restart.
func (p *pair) compareAPI(tops bool) {
	time.Sleep(300 * time.Millisecond)
	for _, path := range []string{
		"/control/querylog?limit=2000", "/control/querylog?limit=50&search=blocked", "/control/stats", "/control/status", "/control/dns_info",
		"/control/querylog?response_status=filtered&limit=100", "/control/querylog?response_status=processed&limit=100",
		"/control/filtering/status", "/control/clients",
	} {
		va, vb := strip(getJSON(p.a, path)), strip(getJSON(p.b, path))
		if !tops && path == "/control/stats" {
			for _, v := range []any{va, vb} {
				maps.DeleteFunc(v.(map[string]any), func(k string, _ any) bool { return strings.HasPrefix(k, "top_") })
			}
		}
		if reflect.DeepEqual(va, vb) {
			continue
		}
		p.report("api "+path, firstDiff("", va, vb))
	}
}

func firstDiff(path string, a, b any) string {
	switch x := a.(type) {
	case map[string]any:
		y, ok := b.(map[string]any)
		if !ok {
			break
		}
		for k := range x {
			if _, has := y[k]; !has {
				return fmt.Sprintf("%s.%s missing in B, A=%v", path, k, x[k])
			}
			if !reflect.DeepEqual(x[k], y[k]) {
				return firstDiff(path+"."+k, x[k], y[k])
			}
		}
		for k := range y {
			if _, has := x[k]; !has {
				return fmt.Sprintf("%s.%s only in B: %v", path, k, y[k])
			}
		}
	case []any:
		y, ok := b.([]any)
		if !ok || len(x) != len(y) {
			break
		}
		for i := range x {
			if !reflect.DeepEqual(x[i], y[i]) {
				return firstDiff(fmt.Sprintf("%s[%d]", path, i), x[i], y[i])
			}
		}
	}

	return fmt.Sprintf("%s\nA=%.1500s\nB=%.1500s", path, fmt.Sprint(a), fmt.Sprint(b))
}

// lines reads a file of a server without the values that differ on every run.
func lines(s *server, name string, drop *regexp.Regexp) (l []string) {
	b, err := os.ReadFile(s.dir + "/" + name)
	if err != nil {
		return []string{strings.ReplaceAll(err.Error(), s.dir, "WORK")}
	}

	return strings.Split(drop.ReplaceAllString(s.hidePorts(string(b)), ""), "\n")
}

var (
	randomConfig = regexp.MustCompile(`uid: [0-9a-f-]{36}`)
	randomLog    = regexp.MustCompile(`"(T|Elapsed)":("[^"]*"|\d+),?`)
)

func (p *pair) compareConfig() {
	p.compareLines("config", lines(p.a, "AdGuardHome.yaml", randomConfig), lines(p.b, "AdGuardHome.yaml", randomConfig))
}

// compareLogFile compares the query log on disk.  With parallel clients its
// order is random, and so is the ID in the stored answers.
func (p *pair) compareLogFile() {
	count := func(s *server) (n int) { return len(lines(s, "data/querylog.json", randomLog)) }
	a, b := count(p.a), count(p.b)
	if d := a - b; d > 5+a/500 || -d > 5+a/500 {
		p.report("querylog.json", fmt.Sprintf("lines A=%d B=%d", a, b))
	}
}

func (p *pair) compareLines(what string, la, lb []string) {
	for i := range min(len(la), len(lb)) {
		if la[i] != lb[i] {
			p.report(what, fmt.Sprintf("line %d A=%q B=%q", i+1, la[i], lb[i]))

			return
		}
	}
	if len(la) != len(lb) {
		p.report(what, fmt.Sprintf("lines A=%d B=%d", len(la), len(lb)))
	}
}
