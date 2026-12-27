// Command rss measures the resident memory of the Go filtering engines.  The
// arguments are a data directory with the list in filters/1.txt and, optionally,
// the number of rebuilds.  It is the
// counterpart of the rss example of agh-filtering.
package main

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/miekg/dns"
)

func mib(key string) int {
	data, err := os.ReadFile("/proc/self/status")
	check(err)
	for _, line := range strings.Split(string(data), "\n") {
		if rest, ok := strings.CutPrefix(line, key+":"); ok {
			kib, convErr := strconv.Atoi(strings.Fields(rest)[0])
			check(convErr)

			return kib / 1024
		}
	}

	return 0
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}

func main() {
	d, err := filtering.New(&filtering.Config{
		Logger:           slogutil.NewDiscardLogger(),
		DataDir:          os.Args[1],
		FilteringEnabled: true,
		Filters: []filtering.FilterYAML{{
			Enabled: true,
			URL:     "http://lists.example/1",
			Filter:  filtering.Filter{ID: 1},
		}},
	}, nil)
	check(err)

	d.EnableFilters(false)
	built := mib("VmRSS")
	rebuilds := 3
	if len(os.Args) > 2 {
		rebuilds, err = strconv.Atoi(os.Args[2])
		check(err)
	}
	for range rebuilds {
		d.EnableFilters(false)
	}
	rebuilt, peak := mib("VmRSS"), mib("VmHWM")

	setts := d.Settings()
	setts.ProtectionEnabled = true
	setts.FilteringEnabled = true
	run := func(suffix string, want bool) float64 {
		const n = 1_000_000
		names := make([]string, n)
		for i := range names {
			names[i] = fmt.Sprintf("d%d.%s", i*7919%n, suffix)
		}
		start := time.Now()
		for _, name := range names {
			res, checkErr := d.CheckHost(name, dns.TypeA, setts)
			check(checkErr)
			if res.IsFiltered != want {
				log.Fatalf("%s: filtered %v", name, res.IsFiltered)
			}
		}

		return float64(time.Since(start).Nanoseconds()) / n
	}
	run("example.com", true)
	hit := run("example.com", true)
	miss := run("example.org", false)
	fmt.Printf("built=%d rebuilt=%d peak=%d hit_ns=%.0f miss_ns=%.0f\n", built, rebuilt, peak, hit, miss)
}
