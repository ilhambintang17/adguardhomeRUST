package main

import (
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"time"
)

// step is one change over the API.  After it both servers must answer the same,
// with no remains of the old state in a cache.
type step struct {
	method string
	path   string
	body   string

	// wait is the time to let pass after the change.
	wait time.Duration
}

// liveSteps changes everything that can affect an answer while the server runs.
// {{LIST}} is the URL of a filter list that changes before each refresh.
var liveSteps = []step{
	{"POST", "filtering/set_rules", `{"rules":["||live1.example^","||host1.example^$dnsrewrite=192.0.2.99","@@||blocked.test^"]}`, 0},
	{"POST", "filtering/set_rules", `{"rules":["||www1.example^","/^api[0-9]\\.example$/"]}`, 0},
	{"POST", "filtering/set_rules", `{"rules":[]}`, 0},
	{"POST", "rewrite/add", `{"domain":"host2.example","answer":"192.0.2.98","enabled":true}`, 0},
	{"POST", "rewrite/add", `{"domain":"*.wild.example","answer":"host3.example","enabled":true}`, 0},
	{"POST", "rewrite/delete", `{"domain":"host2.example","answer":"192.0.2.98"}`, 0},
	{"PUT", "blocked_services/update", `{"ids":["youtube","facebook"],"schedule":{"time_zone":"UTC"}}`, 0},
	{"PUT", "blocked_services/update", `{"ids":[],"schedule":{"time_zone":"UTC"}}`, 0},
	{"PUT", "safesearch/settings", `{"enabled":true,"google":true,"bing":true,"youtube":true,"duckduckgo":true}`, 0},
	{"PUT", "safesearch/settings", `{"enabled":false}`, 0},
	{"POST", "dns_config", `{"blocking_mode":"custom_ip","blocking_ipv4":"192.0.2.13","blocking_ipv6":"2001:db8::13"}`, 0},
	{"POST", "dns_config", `{"blocking_mode":"refused","blocked_response_ttl":77}`, 0},
	{"POST", "dns_config", `{"disable_ipv6":true,"edns_cs_enabled":true,"dnssec_enabled":true}`, 0},
	{"POST", "dns_config", `{"disable_ipv6":false,"edns_cs_enabled":false,"dnssec_enabled":false,"blocking_mode":"default"}`, 0},
	{"POST", "dns_config", `{"cache_ttl_min":40,"cache_ttl_max":50}`, 0},
	{"POST", "dns_config", `{"cache_ttl_min":0,"cache_ttl_max":2,"cache_optimistic":true}`, 0},
	{"GET", "status", "", 3100 * time.Millisecond},
	{"POST", "dns_config", `{"cache_enabled":false}`, 0},
	{"POST", "dns_config", `{"cache_enabled":true,"cache_optimistic":false,"cache_ttl_max":0}`, 0},
	{"POST", "dns_config", `{"upstream_dns":["[/example/]127.0.0.1:{{STUB2}}","127.0.0.1:{{STUB}}"],"upstream_mode":"parallel"}`, 0},
	{"POST", "cache_clear", "", 0},
	{"POST", "protection", `{"enabled":false,"duration":1200}`, 0},
	{"GET", "status", "", 1300 * time.Millisecond},
	{"POST", "protection", `{"enabled":true}`, 0},
	{"POST", "access/set", `{"allowed_clients":[],"disallowed_clients":["127.0.0.9"],"blocked_hosts":["host5.example","*.cdn.ov.test"]}`, 0},
	{"POST", "access/set", `{"allowed_clients":[],"disallowed_clients":[],"blocked_hosts":[]}`, 0},
	{"POST", "clients/add", `{"name":"live","ids":["127.0.0.1"],"use_global_settings":false,"filtering_enabled":false,"use_global_blocked_services":true}`, 0},
	{"POST", "clients/update", `{"name":"live","data":{"name":"live","ids":["127.0.0.1"],"use_global_settings":true,"use_global_blocked_services":false,"blocked_services":["tiktok"],"upstreams":["127.0.0.1:{{STUB2}}"]}}`, 0},
	{"POST", "clients/delete", `{"name":"live"}`, 0},
	{"POST", "filtering/add_url", `{"name":"live","url":"{{LIST}}","whitelist":false}`, 0},
	{"POST", "filtering/refresh", `{"whitelist":false}`, 0},
	{"POST", "filtering/set_url", `{"url":"{{LIST}}","whitelist":false,"data":{"name":"live","url":"{{LIST}}","enabled":false}}`, 0},
	{"POST", "filtering/remove_url", `{"url":"{{LIST}}","whitelist":false}`, 0},
	{"POST", "filtering/config", `{"enabled":false,"interval":24}`, 0},
	{"POST", "filtering/config", `{"enabled":true,"interval":0}`, 0},
	{"POST", "querylog_clear", "", 0},
	{"POST", "stats_reset", "", 0},
	{"PUT", "querylog/config/update", `{"enabled":true,"anonymize_client_ip":true,"interval":86400000,"ignored":["host4.example"],"ignored_enabled":true}`, 0},
	{"PUT", "stats/config/update", `{"enabled":true,"interval":86400000,"ignored":["www2.example"],"ignored_enabled":true}`, 0},
}

// settle is the time that a server gets to apply a change.
const settle = 150 * time.Millisecond

func (s *server) call(st step, list string) string {
	body := strings.ReplaceAll(s.fill(st.body), "{{LIST}}", list)
	req := must(http.NewRequest(st.method, "http://"+s.addr("WEB")+"/control/"+st.path, strings.NewReader(body)))
	if body != "" {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err.Error()
	}
	defer func() { _ = resp.Body.Close() }()
	text := string(must(io.ReadAll(resp.Body)))
	if st.method == http.MethodGet {
		// The status has times, and compareAPI covers it.
		text = ""
	}

	return s.hidePorts(fmt.Sprintf("%d %s", resp.StatusCode, text))
}

// live changes the settings step by step and compares the answers after each.
func (p *pair) live() {
	var version atomic.Int32
	lists := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = fmt.Fprintf(w, "! Title: Live\n||host%d.example^\n||www%d.example^$dnsrewrite=192.0.2.90\n", version.Load(), version.Load())
	}))
	defer lists.Close()

	hosts := strings.Fields(`host1 host2 host3 host4 host5 www1 www2 api1 live1 a.wild nx1 cdn1`)
	for i := range hosts {
		hosts[i] += ".example"
	}
	hosts = append(hosts, "blocked.test", "www.youtube.com", "www.google.com", "tiktok.com", "ads.cdn.ov.test")
	udpA, udpB := newClient("udp", p.a, 1), newClient("udp", p.b, 1)
	if len(p.a.opts.Protocols) > 0 {
		udpA, udpB = newClient("tcp", p.a, 1), newClient("tcp", p.b, 1)
	}
	dohA, dohB := newClient("doh1", p.a, 2), newClient("doh1", p.b, 2)
	r := rand.New(rand.NewPCG(*seed, 5))
	for i, st := range liveSteps {
		if st.path == "filtering/refresh" {
			version.Add(1)
		}
		what := fmt.Sprintf("live %d %s %.60s", i, st.path, st.body)
		if a, b := p.a.call(st, lists.URL), p.b.call(st, lists.URL); a != b {
			p.report(what, fmt.Sprintf("answer A=%q B=%q", a, b))
		}
		// The original loads new rules in the background after it answers.
		time.Sleep(settle + st.wait)
		for _, host := range hosts {
			for _, typ := range []uint16{1, 28} {
				raw := question(r, host, typ)
				ca, cb, proto := udpA, udpB, "udp"
				if r.IntN(4) == 0 {
					ca, cb, proto = dohA, dohB, "doh1"
				}
				a, b := p.ask(ca, cb, raw)
				if d := p.compare(raw, a, b, onWire(proto), false); d != "" {
					p.report(what, d+"\n"+describe(raw))
				}
			}
		}
	}
	p.compareAPI(true)
}
