// Command diff answers the calls of the differential tests of agh-querylog with
// the public API of internal/querylog.  A line in is {"f":name,"a":[hex...]},
// a line out is {"ok":hex} or {"err":hex}.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/AdGuardHome/internal/querylog"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

type registry map[string]http.HandlerFunc

// Register implements the aghhttp.Registrar interface for registry.
func (r registry) Register(method, path string, h http.HandlerFunc) { r[method+" "+path] = h }

var (
	routes  = registry{}
	log     querylog.QueryLog
	dir     string
	clients map[string]*querylog.Client
)

func findClient(ids []string) (c *querylog.Client, err error) {
	for _, id := range ids {
		if c = clients[id]; c != nil {
			return c, nil
		}
	}

	return nil, nil
}

// setClients reads lines of "id name flags".
func setClients(spec string) {
	clients = map[string]*querylog.Client{}
	for line := range strings.Lines(spec) {
		f := strings.Fields(line)
		if len(f) == 3 {
			clients[f[0]] = &querylog.Client{Name: f[1], IgnoreQueryLog: f[2] == "ignore"}
		}
	}
}

func request(method, path, query string, body []byte) (out []byte) {
	rec := httptest.NewRecorder()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.URL = &url.URL{Path: path, RawQuery: query}

	defer func() {
		if p := recover(); p != nil {
			out = []byte("500 index out of range\n")
		}
	}()

	routes[method+" "+path](rec, req)

	return append(fmt.Appendf(nil, "%d ", rec.Code), rec.Body.Bytes()...)
}

func configure(anonymize bool, ignored string) {
	list := []string{}
	if ignored != "" {
		list = strings.Split(ignored, "\n")
	}
	body, _ := json.Marshal(map[string]any{
		"ignored":             list,
		"interval":            float64(365 * 24 * 3600 * 1000),
		"enabled":             true,
		"anonymize_client_ip": anonymize,
	})
	request(http.MethodPut, "/control/querylog/config/update", "", body)
}

func files() (current, rotated string) {
	current = filepath.Join(dir, "querylog.json")

	return current, current + ".1"
}

func clearFiles() {
	current, rotated := files()
	_ = os.Remove(current)
	_ = os.Remove(rotated)
}

// search: current, rotated, query, anonymize, ignored, clients.  An empty file
// is not written.
func search(a [][]byte) []byte {
	clearFiles()
	current, rotated := files()
	for i, name := range []string{current, rotated} {
		if len(a[i]) > 0 {
			must(os.WriteFile(name, a[i], 0o600))
		}
	}
	setClients(string(a[5]))
	configure(string(a[3]) == "1", string(a[4]))

	return request(http.MethodGet, "/control/querylog", string(a[2]), nil)
}

var timeRe = regexp.MustCompile(`"(T|time|oldest)":"[0-9][^"]*"`)

func mask(b []byte) []byte { return timeRe.ReplaceAll(b, []byte(`"$1":"T"`)) }

func msg(b []byte) *dns.Msg {
	if len(b) == 0 {
		return nil
	}
	m := &dns.Msg{}
	if m.Unpack(b) != nil {
		return nil
	}

	return m
}

func num(b []byte) int64 {
	n, err := strconv.ParseInt(string(b), 10, 64)
	must(err)

	return n
}

func rewriteValue(kind, s string) rules.RRValue {
	switch kind {
	case "ip":
		return netip.MustParseAddr(s)
	case "mx":
		return &rules.DNSMX{Exchange: s, Preference: 10}
	case "srv":
		return &rules.DNSSRV{Target: s, Priority: 1, Weight: 2, Port: 3}
	case "svcb":
		return &rules.DNSSVCB{Params: map[string]string{"b": s, "a": "1"}, Target: s, Priority: 7}
	case "text":
		return s
	default:
		return nil
	}
}

// result reads lines: "reason n", "filtered", "service s", "canon s",
// "iplist a", "rule id ip text", "rcode n", "rr type kind value".
func result(spec string) (r *filtering.Result) {
	r = &filtering.Result{}
	rewrite := func() *filtering.DNSRewriteResult {
		if r.DNSRewriteResult == nil {
			r.DNSRewriteResult = &filtering.DNSRewriteResult{}
		}

		return r.DNSRewriteResult
	}
	for line := range strings.Lines(spec) {
		f := strings.SplitN(strings.TrimSuffix(line, "\n"), " ", 4)
		switch f[0] {
		case "reason":
			r.Reason = filtering.Reason(num([]byte(f[1])))
		case "filtered":
			r.IsFiltered = true
		case "service":
			r.ServiceName = f[1]
		case "canon":
			r.CanonName = f[1]
		case "iplist":
			r.IPList = append(r.IPList, netip.MustParseAddr(f[1]))
		case "rule":
			rule := &filtering.ResultRule{FilterListID: rulelist.APIID(num([]byte(f[1]))), Text: f[3]}
			if f[2] != "-" {
				rule.IP = netip.MustParseAddr(f[2])
			}
			r.Rules = append(r.Rules, rule)
		case "rcode":
			rewrite().RCode = rules.RCode(num([]byte(f[1])))
		case "rr":
			w := rewrite()
			if w.Response == nil {
				w.Response = filtering.DNSRewriteResultResponse{}
			}
			t := uint16(num([]byte(f[1])))
			w.Response[t] = append(w.Response[t], rewriteValue(f[2], f[3]))
		}
	}

	return r
}

// add: name, qtype, qclass, ecs, clientID, clientIP, proto, upstream, elapsed,
// flags, answer, orig, result.  It gives the written line and the search of it.
func add(a [][]byte) []byte {
	clearFiles()
	setClients("")
	configure(false, "")
	params := &querylog.AddParams{
		Question: &dns.Msg{Question: []dns.Question{{
			Name:   string(a[0]),
			Qtype:  uint16(num(a[1])),
			Qclass: uint16(num(a[2])),
		}}},
		ClientID:          string(a[4]),
		ClientIP:          net.ParseIP(string(a[5])),
		ClientProto:       querylog.ClientProto(a[6]),
		Upstream:          string(a[7]),
		Elapsed:           time.Duration(num(a[8])),
		Cached:            bytes.Contains(a[9], []byte("c")),
		AuthenticatedData: bytes.Contains(a[9], []byte("a")),
		Answer:            msg(a[10]),
		OrigAnswer:        msg(a[11]),
		Result:            result(string(a[12])),
	}
	if len(a[3]) > 0 {
		_, n, err := net.ParseCIDR(string(a[3]))
		must(err)
		params.ReqECS = n
	}
	log.Add(params)
	must(log.Shutdown(context.Background()))

	current, _ := files()
	line, _ := os.ReadFile(current)
	found := request(http.MethodGet, "/control/querylog", "", nil)

	return mask(append(line, found...))
}

// shouldLog: host, ids, ignored, clients.
func shouldLog(a [][]byte) []byte {
	setClients(string(a[3]))
	configure(false, string(a[2]))

	return fmt.Appendf(nil, "%t", log.ShouldLog(string(a[0]), 1, 1, strings.Fields(string(a[1]))))
}

// config: body of the update.  It gives both answers.
func config(a [][]byte) []byte {
	configure(false, "")
	out := request(http.MethodPut, "/control/querylog/config/update", "", a[0])

	return append(out, request(http.MethodGet, "/control/querylog/config", "", nil)...)
}

// initialConfig returns the configuration before the first update.
func initialConfig(_ [][]byte) []byte {
	return request(http.MethodGet, "/control/querylog/config", "", nil)
}

func must(err error) {
	if err != nil {
		panic(err)
	}
}

func main() {
	var err error
	dir, err = os.MkdirTemp("", "agh-querylog-oracle")
	must(err)
	defer func() { _ = os.RemoveAll(dir) }()

	ignored, err := aghnet.NewIgnoreEngine(nil, false)
	must(err)
	log, err = querylog.New(querylog.Config{
		Logger:         slogutil.NewDiscardLogger(),
		Ignored:        ignored,
		Anonymizer:     aghnet.NewIPMut(nil),
		ConfigModifier: agh.EmptyConfigModifier{},
		HTTPReg:        routes,
		FindClient:     findClient,
		BaseDir:        dir,
		RotationIvl:    365 * 24 * time.Hour,
		MemSize:        100,
		Enabled:        true,
		FileEnabled:    true,
	})
	must(err)
	// Start rotates once; there is no file yet.
	must(log.Start(context.Background()))
	time.Sleep(200 * time.Millisecond)

	ops := map[string]func([][]byte) []byte{
		"initial_config": initialConfig,
		"search":         search,
		"add":            add,
		"should_log":     shouldLog,
		"config":         config,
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
