// Command dnsdiff sends the same DNS packets to two AdGuard Home binaries and
// reports every difference in their answers, query logs, and statistics.
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/AdguardTeam/dnscrypt"
	"github.com/miekg/dns"
	"go.yaml.in/yaml/v4"
)

var discard = slog.New(slog.DiscardHandler)

// transient counts the differences that went away when asked again.  Compare it
// with the count of a run of the reference against itself.
var transient atomic.Int64

// persistent counts the real differences.  After a few of them the run stops
// asking again, so that a broken build fails fast.
var persistent atomic.Int64

var verbose = flag.Bool("v", false, "print timings per worker")

type server struct {
	ports map[string]int
	dir   string
	stamp string
	cmd   *exec.Cmd
}

func (s *server) addr(p string) string { return fmt.Sprintf("127.0.0.1:%d", s.ports[p]) }

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}

func start(bin, here, scenario string, base, stub int) (s *server) {
	s = &server{dir: must(os.MkdirTemp("", "dnsdiff")), ports: map[string]int{}}
	repl := []string{"{{STUB}}", strconv.Itoa(stub), "{{HERE}}", here, "{{WORK}}", s.dir}
	for i, p := range []string{"WEB", "DNS", "HTTPS", "DOT", "DC"} {
		s.ports[p] = base + i
		repl = append(repl, "{{"+p+"}}", strconv.Itoa(base+i))
	}
	conf := must(os.ReadFile(filepath.Join(here, "scenarios", scenario+".yaml")))
	conf = []byte(strings.NewReplacer(repl...).Replace(string(conf)))
	if err := os.WriteFile(s.dir+"/AdGuardHome.yaml", conf, 0o600); err != nil {
		panic(err)
	}
	fdir := s.dir + "/data/filters"
	_ = os.MkdirAll(fdir, 0o700)
	for _, f := range must(filepath.Glob(here + "/lists/*.txt")) {
		_ = os.WriteFile(filepath.Join(fdir, filepath.Base(f)), must(os.ReadFile(f)), 0o600)
	}
	rc := &dnscrypt.ResolverConfig{}
	if err := yaml.Unmarshal(must(os.ReadFile(here+"/dnscrypt.yaml")), rc); err != nil {
		panic(err)
	}
	st := must(rc.CreateStamp(s.addr("DC")))
	s.stamp = st.String()

	logf := must(os.Create(s.dir + "/log"))
	s.cmd = exec.Command(bin, "-c", s.dir+"/AdGuardHome.yaml", "-w", s.dir, "--no-check-update", "--no-permcheck")
	s.cmd.Stdout, s.cmd.Stderr = logf, logf
	s.cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	if err := s.cmd.Start(); err != nil {
		panic(err)
	}
	c := &udpClient{addr: s.addr("DNS")}
	m := new(dns.Msg)
	m.SetQuestion("ready.example.", dns.TypeNS)
	raw := must(m.Pack())
	for range 100 {
		if _, err := c.exchange(raw); err == nil {
			return s
		}
		time.Sleep(50 * time.Millisecond)
	}
	b, _ := os.ReadFile(s.dir + "/log")
	panic(fmt.Sprintf("%s did not start:\n%s", bin, b))
}

func (s *server) stop() {
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan struct{})
	go func() { _ = s.cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		fmt.Println("DIFF shutdown: did not stop on SIGTERM", s.cmd.Path)
		_ = s.cmd.Process.Kill()
	}
}

// norm renders a response without its ID.  TTLs are returned separately.
// Owner names lose their case if fold is true: with parallel clients a server
// may answer several equal questions from one upstream answer.
func norm(b []byte, fold bool) (text string, ttls []uint32, size int) {
	m := new(dns.Msg)
	if err := m.Unpack(b); err != nil {
		return fmt.Sprintf("unparsable %x", b[min(2, len(b)):]), nil, len(b)
	}
	m.Id = 0
	for _, sec := range [][]dns.RR{m.Answer, m.Ns, m.Extra} {
		for _, rr := range sec {
			if h := rr.Header(); h.Rrtype != dns.TypeOPT {
				if fold {
					h.Name = strings.ToLower(h.Name)
				}
				ttls = append(ttls, h.Ttl)
				h.Ttl = 0
			}
		}
	}

	return m.String(), ttls, len(b)
}

func compare(a, b []byte, ea, eb error, wire, fold bool) (diff string) {
	if ea != nil || eb != nil {
		if fmt.Sprint(ea) == fmt.Sprint(eb) {
			return ""
		}

		return fmt.Sprintf("error A=%v B=%v", ea, eb)
	}
	ta, la, sa := norm(a, fold)
	tb, lb, sb := norm(b, fold)
	if ta != tb {
		return fmt.Sprintf("message\n--- A\n%s\n--- B\n%s", ta, tb)
	}
	for i := range la {
		// A cached answer can cross a second boundary between the two asks.
		if d := int64(la[i]) - int64(lb[i]); d > 1 || d < -1 {
			return fmt.Sprintf("ttl %d A=%v B=%v\n%s", i, la, lb, ta)
		}
	}
	if wire && sa != sb {
		return fmt.Sprintf("wire size A=%d B=%d\n%s", sa, sb, ta)
	}

	return ""
}

func main() {
	binA := flag.String("a", "", "reference binary")
	binB := flag.String("b", "", "binary under test")
	scen := flag.String("s", "all", "comma-separated scenarios or all")
	n := flag.Int("n", 20000, "queries per scenario")
	workers := flag.Int("w", 16, "parallel workers")
	seed := flag.Uint64("seed", 1, "random seed")
	names := flag.Int("names", 2000, "random name pool")
	protos := flag.String("p", "udp,tcp,dot,doh,doh1,doh3,doq,dnscrypt", "protocols")
	here := flag.String("here", "rust/oracle/dnsdiff", "path of this directory")
	bad := flag.Int("bad", 2000, "malformed packets per scenario")
	api := flag.Bool("api", true, "compare query log, statistics, and configuration")
	show := flag.Int("show", 5, "differences to print per scenario")
	base := flag.Int("port", 21000, "first port")
	seq := flag.Int("seq", 1200, "ordered queries before the API comparison")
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
			p := *base + i*20
			runStub(fmt.Sprintf("127.0.0.1:%d", p))
			a := start(*binA, dir, sc, p+1, p)
			b := start(*binB, dir, sc, p+8, p)
			t := time.Now()
			var diffs atomic.Int64
			var mu sync.Mutex
			report := func(what, d string) {
				if d == "" {
					return
				}
				if c := diffs.Add(1); c <= int64(*show) {
					mu.Lock()
					defer mu.Unlock()
					fmt.Printf("DIFF [%s] %s: %s\n", sc, what, d)
				}
			}

			if *api {
				// One worker, so that both query logs have the same order.
				run(a, b, *seq, 1, *seed+99, *names, []string{"udp"}, 0, report)
				compareAPI(a, b, report)
			}
			run(a, b, *n, *workers, *seed, *names, strings.Split(*protos, ","), *bad, report)
			a.stop()
			b.stop()
			if *api {
				compareConfig(a, b, report)
			}
			d := diffs.Load()
			total.Add(d)
			fmt.Printf("scenario %-10s queries=%d malformed=%d diffs=%d in %s\n", sc, *n, *bad, d, time.Since(t).Round(time.Millisecond))
			if d == 0 {
				_ = os.RemoveAll(a.dir)
				_ = os.RemoveAll(b.dir)
			} else {
				fmt.Println("  kept", a.dir, b.dir)
			}
		})
	}
	all.Wait()
	fmt.Println("total diffs", total.Load(), "transient", transient.Load())
	if total.Load() > 0 {
		os.Exit(1)
	}
}

// exchangeBoth asks both servers at the same time.  If only one of them
// answered, it asks again, since a busy machine can cause a timeout.
func exchangeBoth(ca, cb client, raw []byte) (ra, rb []byte, ea, eb error) {
	for range 3 {
		var g sync.WaitGroup
		g.Go(func() { ra, ea = ca.exchange(raw) })
		rb, eb = cb.exchange(raw)
		g.Wait()
		if (ea == nil) == (eb == nil) {
			break
		}
	}

	return ra, rb, ea, eb
}

func run(a, b *server, n, workers int, seed uint64, names int, protos []string, bad int, report func(what, d string)) {
	var wg sync.WaitGroup
	for w := range workers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(seed, uint64(w)))
			proto := protos[w%len(protos)]
			began, silent := time.Now(), map[string]int{}
			defer func() {
				if *verbose {
					fmt.Println("timing", proto, n/workers, time.Since(began).Round(time.Millisecond), silent)
				}
			}()
			ca, cb := newClient(proto, a), newClient(proto, b)
			for i := range n / workers {
				raw := genQuery(r, names)
				ra, rb, ea, eb := exchangeBoth(ca, cb, raw)
				if ea != nil {
					q := new(dns.Msg)
					_ = q.Unpack(raw)
					k := fmt.Sprintf("op%d q%d", q.Opcode, len(q.Question))
					if len(q.Question) == 1 {
						k += " " + q.Question[0].String()
					}
					silent[k+" "+ea.Error()]++
				}
				wire := proto == "udp" || proto == "tcp" || proto == "dot"
				d := compare(ra, rb, ea, eb, wire, workers > 1)
				if d != "" && workers > 1 && persistent.Load() < 20 {
					// The recursion detector and a cache filled by another
					// client make a few answers depend on timing.  Such a
					// difference goes away when asked again.
					for range 6 {
						time.Sleep(time.Duration(1050+r.IntN(900)) * time.Millisecond)
						ra, rb, ea, eb = exchangeBoth(ca, cb, raw)
						again := compare(ra, rb, ea, eb, wire, true)
						if again == "" {
							transient.Add(1)
							d = ""

							break
						}
					}
				}
				if d != "" {
					persistent.Add(1)
					q := new(dns.Msg)
					_ = q.Unpack(raw)
					report(fmt.Sprintf("%s w%d#%d", proto, w, i), fmt.Sprintf("%s\nquery %s", d, q))
				}
			}
		})
	}
	wg.Wait()

	// Malformed packets go last and in parallel: most of them time out.
	const badWorkers = 64
	for w := range badWorkers {
		wg.Go(func() {
			r := rand.New(rand.NewPCG(seed+7, uint64(w)))
			proto := []string{"udp", "tcp"}[w%2]
			ca, cb := newClient(proto, a), newClient(proto, b)
			for range bad / badWorkers {
				raw := mutate(r, genQuery(r, names))
				if len(raw) < 2 {
					continue
				}
				ra, rb, ea, eb := exchangeBoth(ca, cb, raw)
				report("malformed "+proto, func() string {
					d := compare(ra, rb, ea, eb, false, true)
					if d != "" {
						d += fmt.Sprintf("\npacket %x", raw)
					}

					return d
				}())
			}
		})
	}
	wg.Wait()
}

func getJSON(s *server, path string) (v any) {
	r, err := http.Get("http://" + s.addr("WEB") + path)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = r.Body.Close() }()
	b := must(io.ReadAll(r.Body))
	if json.Unmarshal(b, &v) != nil {
		return string(b)
	}

	return v
}

// strip removes values that depend on time or on the port of the server.
func strip(v any) any {
	switch v := v.(type) {
	case map[string]any:
		for _, k := range []string{"time", "elapsedMs", "oldest", "avg_processing_time", "top_upstreams_avg_time", "start_time", "http_port", "dns_port", "dns_addresses", "last_updated"} {
			delete(v, k)
		}
		for k, x := range v {
			v[k] = strip(x)
			// Ties in the top lists have no defined order.
			if l, ok := x.([]any); ok && strings.HasPrefix(k, "top_") {
				l = dropTies(l)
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

func compareAPI(a, b *server, report func(what, d string)) {
	time.Sleep(300 * time.Millisecond)
	for _, p := range []string{
		"/control/querylog?limit=1000", "/control/querylog?limit=50&search=blocked", "/control/stats", "/control/status", "/control/dns_info",
		"/control/querylog?response_status=filtered&limit=100", "/control/querylog?response_status=processed&limit=100",
		"/control/filtering/status", "/control/clients",
	} {
		va, vb := strip(getJSON(a, p)), strip(getJSON(b, p))
		if reflect.DeepEqual(va, vb) {
			continue
		}
		report("api "+p, firstDiff("", va, vb))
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

func compareConfig(a, b *server, report func(what, d string)) {
	read := func(s *server) []string {
		t := string(must(os.ReadFile(s.dir + "/AdGuardHome.yaml")))
		t = strings.ReplaceAll(t, s.dir, "WORK")
		for p, n := range s.ports {
			t = strings.ReplaceAll(t, strconv.Itoa(n), p)
		}

		t = regexp.MustCompile(`uid: [0-9a-f-]{36}`).ReplaceAllString(t, "uid: UID")

		return strings.Split(t, "\n")
	}
	la, lb := read(a), read(b)
	for i := range min(len(la), len(lb)) {
		if la[i] != lb[i] {
			report("config", fmt.Sprintf("line %d A=%q B=%q", i+1, la[i], lb[i]))

			return
		}
	}
	if len(la) != len(lb) {
		report("config", fmt.Sprintf("lines A=%d B=%d", len(la), len(lb)))
	}
}
