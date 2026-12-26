package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/filterlist"
)

func benchRSS() (kb uint64) {
	data, err := os.ReadFile("/proc/self/smaps_rollup")
	if err != nil {
		panic(err)
	}
	for line := range strings.SplitSeq(string(data), "\n") {
		if strings.HasPrefix(line, "Rss:") {
			_, err = fmt.Sscanf(line, "Rss: %d kB", &kb)
			if err != nil {
				panic(err)
			}
			return kb
		}
	}

	panic("missing Rss in /proc/self/smaps_rollup")
}

func benchRules(count int) {
	runtime.GC()
	base := benchRSS()
	var text strings.Builder
	hostnames := make([]string, 0, count)
	for i := range count {
		host := fmt.Sprintf("ad%d.blocked.example", i)
		hostnames = append(hostnames, host)
		fmt.Fprintf(&text, "||%s^\n", host)
	}
	s, err := filterlist.NewRuleStorage([]filterlist.Interface{filterlist.NewString(&filterlist.StringConfig{
		RulesText: text.String(),
		ID:        1,
	})})
	if err != nil {
		panic(err)
	}
	defer func() { _ = s.Close() }()

	engine := urlfilter.NewDNSEngine(s)
	runtime.GC()
	indexed := benchRSS()
	cold := runBench(engine, hostnames, 1, true)
	runtime.GC()
	warmed := benchRSS()
	hit := runBench(engine, hostnames, 5, true)
	missHosts := make([]string, 0, count)
	for i := range count {
		missHosts = append(missHosts, fmt.Sprintf("ad%d.allowed.example", i))
	}
	miss := runBench(engine, missHosts, 5, false)
	fmt.Printf("rules=%d baseline_kib=%d indexed_kib=%d warmed_kib=%d bytes_per_rule=%.2f cold_ns=%.1f hit_ns=%.1f miss_ns=%.1f\n",
		engine.RulesCount(), base, indexed, warmed, float64(warmed-base)*1024/float64(count),
		cold, hit, miss)
}

func runBench(engine *urlfilter.DNSEngine, hosts []string, rounds int, want bool) (ns float64) {
	result := &urlfilter.DNSResult{}
	req := &urlfilter.DNSRequest{}
	n := 0
	start := time.Now()
	for range rounds {
		for _, host := range hosts {
			req.Hostname = host
			if engine.MatchRequestInto(req, result) {
				n++
			}
			result.Reset()
		}
	}
	elapsed := time.Since(start)

	total := len(hosts) * rounds
	if (want && n != total) || (!want && n != 0) {
		panic(fmt.Sprintf("matched %d of %d, want match %t", n, total, want))
	}

	return float64(elapsed.Nanoseconds()) / float64(total)
}
