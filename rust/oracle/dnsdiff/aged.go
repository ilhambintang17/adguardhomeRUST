package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
)

func (p *pair) seedAgedData(generator string) {
	from := filepath.Join(p.a.dir, "data")
	to := filepath.Join(p.b.dir, "data")
	if out, err := exec.Command(generator, "-out", from).CombinedOutput(); err != nil {
		panic(fmt.Sprintf("ageddata: %s: %v\n%s", generator, err, out))
	}
	for _, name := range []string{"stats.db", "querylog.json", "querylog.json.1"} {
		data := must(os.ReadFile(filepath.Join(from, name)))
		check(os.WriteFile(filepath.Join(to, name), data, 0o600))
	}
}

func (p *pair) checkAgedData() {
	logsA, statsA := p.readAgedData(p.a)
	logsB, statsB := p.readAgedData(p.b)
	for _, result := range []struct {
		name string
		a, b any
	}{{"querylog", logsA, logsB}, {"stats", statsA, statsB}} {
		if !reflect.DeepEqual(result.a, result.b) {
			p.report("aged data "+result.name, firstDiff("", result.a, result.b))
		}
	}
}

func (p *pair) readAgedData(s *server) (querylog, stats any) {
	querylog = strip(getJSON(s, "/control/querylog?limit=100&search=aged-"))
	logObject, _ := querylog.(map[string]any)
	entries, _ := logObject["data"].([]any)
	if len(entries) != 40 {
		p.report("aged data querylog", fmt.Sprintf("expected 40 entries across both files, got %d", len(entries)))
	}

	stats = strip(getJSON(s, "/control/stats"))
	statsObject, _ := stats.(map[string]any)
	domains, _ := statsObject["top_queried_domains"].([]any)
	seen := map[string]bool{}
	for _, entry := range domains {
		counts, _ := entry.(map[string]any)
		for host := range counts {
			seen[host] = true
		}
	}
	if !seen["aged-2.example.org"] || !seen["aged-4.example.org"] || seen["aged-0.example.org"] {
		p.report("aged data stats", fmt.Sprintf("expected recent units and expiry of the ten-day-old unit, got %v", seen))
	}

	return querylog, stats
}
