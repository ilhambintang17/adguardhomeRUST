package statsoracle_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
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
	TopUpstreamsResp    []map[string]uint64  `json:"top_upstreams_responses"`
	TopUpstreamsAvgTime []map[string]float64 `json:"top_upstreams_avg_time"`
}

func TestStatsRuntimeCases(t *testing.T) {
	input, err := os.ReadFile("cases.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "../runtime")
	cmd.Stdin = bytes.NewReader(input)
	cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running runtime oracle: %v\n%s", err, output)
	}

	sc := bufio.NewScanner(bytes.NewReader(output))
	var rows []resultEnvelope
	for sc.Scan() {
		var row resultEnvelope
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatalf("decoding oracle result: %v", err)
		}
		if row.Err != "" {
			t.Fatalf("runtime oracle error: %s", row.Err)
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 2 {
		t.Fatalf("got %d stats cases, want 2", len(rows))
	}

	var daily, recent statsResult
	if err := json.Unmarshal(rows[0].OK.Steps[6].OK, &daily); err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(rows[0].OK.Steps[7].OK, &recent); err != nil {
		t.Fatal(err)
	}
	if daily.TimeUnits != "days" || recent.TimeUnits != "hours" || daily.NumDNSQueries != 2 || recent.NumDNSQueries != 2 {
		t.Fatalf("month/recent rollup: daily=%+v recent=%+v", daily, recent)
	}
	if len(daily.TopUpstreamsResp) == 0 || daily.TopUpstreamsResp[0]["127.0.0.1:53"] != 1 || len(daily.TopUpstreamsAvgTime) == 0 {
		t.Fatalf("upstream rollup missing: %+v", daily)
	}

	for i, want := range []bool{true, false, false} {
		var got bool
		if err := json.Unmarshal(rows[0].OK.Steps[2+i].OK, &got); err != nil {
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
