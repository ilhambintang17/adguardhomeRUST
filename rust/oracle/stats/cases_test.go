package statsoracle_test

import (
	"encoding/json"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime/golden"
)

type resultEnvelope struct {
	Err string `json:"err"`
	OK  struct {
		Steps []struct {
			Err string          `json:"err"`
			OK  json.RawMessage `json:"ok"`
		} `json:"steps"`
	} `json:"ok"`
}

type statsResult struct {
	TimeUnits           string               `json:"time_units"`
	NumDNSQueries       uint64               `json:"num_dns_queries"`
	DNSQueries          []uint64             `json:"dns_queries"`
	TopUpstreamsResp    []map[string]uint64  `json:"top_upstreams_responses"`
	TopUpstreamsAvgTime []map[string]float64 `json:"top_upstreams_avg_time"`
}

func TestStatsRuntimeCases(t *testing.T) {
	var rows []resultEnvelope
	for _, row := range golden.Run(t) {
		r := resultEnvelope{}
		if err := json.Unmarshal(row.OK, &r.OK); err != nil {
			t.Fatalf("decoding oracle result: %v", err)
		}
		rows = append(rows, r)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d stats cases, want 2", len(rows))
	}

	var daily, recent statsResult
	if err := json.Unmarshal(rows[0].OK.Steps[7].OK, &daily); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rows[0].OK.Steps[8].OK, &recent); err != nil {
		t.Fatal(err)
	}
	if daily.TimeUnits != "days" || recent.TimeUnits != "hours" || daily.NumDNSQueries != 3 || recent.NumDNSQueries != 1 {
		t.Fatalf("month/recent rollup: daily=%+v recent=%+v", daily, recent)
	}
	// The oldest unit (499281) falls before the first whole day, so only the
	// totals count it.  The 24-hour window holds unit 500000 alone.
	var perDay uint64
	for _, n := range daily.DNSQueries {
		perDay += n
	}
	if len(daily.DNSQueries) != 30 || perDay != 2 || daily.DNSQueries[27] != 1 || daily.DNSQueries[29] != 1 {
		t.Fatalf("daily buckets = %v", daily.DNSQueries)
	}
	if len(daily.TopUpstreamsResp) == 0 || daily.TopUpstreamsResp[0]["127.0.0.1:53"] != 1 || len(daily.TopUpstreamsAvgTime) == 0 {
		t.Fatalf("upstream rollup missing: %+v", daily)
	}

	for i, want := range []bool{true, false, false} {
		var got bool
		if err := json.Unmarshal(rows[0].OK.Steps[3+i].OK, &got); err != nil {
			t.Fatalf("decoding should_count result %d: %v", i, err)
		}
		if got != want {
			t.Fatalf("should_count result %d = %t, want %t", i, got, want)
		}
	}

	var beforeReset, afterReset statsResult
	if err := json.Unmarshal(rows[1].OK.Steps[1].OK, &beforeReset); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rows[1].OK.Steps[3].OK, &afterReset); err != nil {
		t.Fatal(err)
	}
	if rows[1].OK.Steps[2].Err != "" || beforeReset.NumDNSQueries != 1 || afterReset.NumDNSQueries != 0 {
		t.Fatalf("reset behavior: before=%d reset=%+v after=%d", beforeReset.NumDNSQueries, rows[1].OK.Steps[2], afterReset.NumDNSQueries)
	}
}
