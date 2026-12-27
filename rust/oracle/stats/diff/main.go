// Command diff answers the calls of the differential tests of agh-stats with
// the public API of internal/stats.  A line in is {"f":name,"a":[hex...]}, a
// line out is {"ok":hex}.
package main

import (
	"bufio"
	"bytes"
	"cmp"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

type registry map[string]http.HandlerFunc

// Register implements the aghhttp.Registrar interface for registry.
func (r registry) Register(method, path string, h http.HandlerFunc) { r[method+" "+path] = h }

// instance is a running statistics module.
type instance struct {
	s      *stats.StatsCtx
	routes registry
	dead   *atomic.Bool
}

var dbPath string

// open starts statistics at the unit id.  The ignored list is comma separated,
// "-" is an empty one.
func open(id uint32, limitHours int, enabled bool, ignored string) (i *instance) {
	list := []string{}
	if ignored != "-" {
		list = strings.Split(ignored, ",")
	}
	engine, err := aghnet.NewIgnoreEngine(list, len(list) > 0)
	must(err)

	i = &instance{routes: registry{}, dead: &atomic.Bool{}}
	dead := i.dead
	i.s, err = stats.New(stats.Config{
		Logger: slogutil.NewDiscardLogger(),
		UnitID: func() uint32 {
			// The flushing goroutine of a closed instance has no other way
			// to stop.
			if dead.Load() {
				runtime.Goexit()
			}

			return id
		},
		ConfigModifier: agh.EmptyConfigModifier{},
		ShouldCountClient: func(ids []string) bool {
			return !slices.ContainsFunc(ids, func(s string) bool { return strings.HasPrefix(s, "x") })
		},
		HTTPReg:  i.routes,
		Ignored:  engine,
		Filename: dbPath,
		Limit:    time.Duration(limitHours) * time.Hour,
		Enabled:  enabled,
	})
	must(err)
	i.s.Start()

	return i
}

func (i *instance) close() {
	must(i.s.Close())
	i.dead.Store(true)
}

func (i *instance) request(method, path, query string, body []byte) (code int, out []byte) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.URL = &url.URL{Path: path, RawQuery: query}
	i.routes[method+" "+path](rec, req)

	return rec.Code, rec.Body.Bytes()
}

// sortTop orders entries with equal values by name; Go orders them at random.
func sortTop[V cmp.Ordered](top []map[string]V) {
	slices.SortStableFunc(top, func(a, b map[string]V) int {
		an, bn := slices.Collect(maps.Keys(a))[0], slices.Collect(maps.Keys(b))[0]

		return cmp.Or(cmp.Compare(b[bn], a[an]), cmp.Compare(an, bn))
	})
}

func (i *instance) stats(query string) (out []byte) {
	code, body := i.request(http.MethodGet, "/control/stats", query, nil)
	if code == http.StatusOK {
		resp := &stats.StatsResp{}
		must(json.Unmarshal(body, resp))
		sortTop(resp.TopQueried)
		sortTop(resp.TopClients)
		sortTop(resp.TopBlocked)
		sortTop(resp.TopUpstreamsResponses)
		sortTop(resp.TopUpstreamsAvgTime)
		buf := &bytes.Buffer{}
		must(json.NewEncoder(buf).Encode(resp))
		body = buf.Bytes()
	}

	return fmt.Appendf(nil, "%d %s", code, body)
}

func num(s string) int64 {
	n, err := strconv.ParseInt(s, 10, 64)
	must(err)

	return n
}

func dash(s string) string {
	if s == "-" {
		return ""
	}

	return s
}

// update reads "client domain result micros [address,micros,flags]...".
func (i *instance) update(f []string) {
	e := &stats.Entry{
		Client:         dash(f[0]),
		Domain:         dash(f[1]),
		Result:         stats.Result(num(f[2])),
		ProcessingTime: time.Duration(num(f[3])) * time.Microsecond,
	}
	for _, u := range f[4:] {
		p := strings.Split(u, ",")
		s := &proxy.UpstreamStatistics{
			Address:       p[0],
			QueryDuration: time.Duration(num(p[1])) * time.Microsecond,
			IsCached:      strings.Contains(p[2], "c"),
		}
		if strings.Contains(p[2], "e") {
			s.Error = os.ErrDeadlineExceeded
		}
		e.UpstreamStats = append(e.UpstreamStats, s)
	}
	i.s.Update(e)
}

// script runs one command on each line.  It begins with "open" and gives the
// answers.
func script(text string) (out []byte) {
	_ = os.Remove(dbPath)
	var i *instance
	for line := range strings.Lines(text) {
		line = strings.TrimSuffix(line, "\n")
		op, rest, _ := strings.Cut(line, " ")
		f := strings.Fields(rest)
		switch op {
		case "open":
			if i != nil {
				i.close()
			}
			i = open(uint32(num(f[0])), int(num(f[1])), f[2] == "1", f[3])
		case "update":
			i.update(f)
		case "stats":
			out = append(out, i.stats(rest)...)
		case "top":
			var ips []string
			for _, ip := range i.s.TopClientsIP(1000) {
				ips = append(ips, ip.String())
			}
			slices.Sort(ips)
			out = fmt.Appendf(out, "top %s\n", strings.Join(ips, " "))
		case "count":
			out = fmt.Appendf(out, "%t\n", i.s.ShouldCount(f[0], 1, 1, f[1:]))
		case "put":
			code, body := i.request(http.MethodPut, "/control/stats/config/update", "", []byte(rest))
			out = fmt.Appendf(out, "%d %s", code, body)
		case "config":
			code, body := i.request(http.MethodGet, "/control/stats/config", "", nil)
			out = fmt.Appendf(out, "%d %s", code, body)
		case "reset":
			code, body := i.request(http.MethodPost, "/control/stats_reset", "", nil)
			out = fmt.Appendf(out, "%d %s\n", code, body)
		}
	}
	i.close()

	return out
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	dir, err := os.MkdirTemp("", "agh-stats-oracle")
	must(err)
	defer func() { _ = os.RemoveAll(dir) }()
	dbPath = filepath.Join(dir, "stats.db")

	ops := map[string]func([][]byte) []byte{
		// script: the commands.
		"script": func(a [][]byte) []byte { return script(string(a[0])) },
		// interop: the commands, the file for the database that Go writes, the
		// unit id, the limit in hours, and the database that Rust wrote.  It
		// gives what Go reads from both.
		"interop": func(a [][]byte) []byte {
			script(string(a[0]))
			data, readErr := os.ReadFile(dbPath)
			must(readErr)
			must(os.WriteFile(string(a[1]), data, 0o600))

			id, limit := uint32(num(string(a[2]))), int(num(string(a[3])))
			read := func(db []byte) []byte {
				must(os.WriteFile(dbPath, db, 0o600))
				i := open(id, limit, true, "-")
				defer i.close()

				return i.stats("")
			}
			goDB, rustDB := read(data), read(a[4])

			return fmt.Appendf(nil, "%s%ssame %t", goDB, rustDB, bytes.Equal(goDB, rustDB))
		},
	}

	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriter(os.Stdout)
	for {
		line, readErr := in.ReadBytes('\n')
		if readErr != nil {
			return
		}
		var call struct {
			F string   `json:"f"`
			A []string `json:"a"`
		}
		must(json.Unmarshal(line, &call))
		args := make([][]byte, len(call.A))
		for i, s := range call.A {
			args[i], err = hex.DecodeString(s)
			must(err)
		}
		fmt.Fprintf(out, "{\"ok\":\"%x\"}\n", ops[call.F](args))
		if in.Buffered() == 0 {
			must(out.Flush())
		}
	}
}
