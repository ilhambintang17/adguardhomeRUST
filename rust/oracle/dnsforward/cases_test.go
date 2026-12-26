package dnsforwardoracle_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

type forwardResult struct {
	Err string `json:"err"`
	OK  struct {
		Steps []struct {
			RCode         int      `json:"rcode"`
			BlockedClient bool     `json:"blocked_client"`
			BlockedRule   string   `json:"blocked_rule"`
			Answers       []string `json:"answers"`
		} `json:"steps"`
		QueryLog string `json:"querylog_json"`
	} `json:"ok"`
}

func TestDNSForwardRuntimeCases(t *testing.T) {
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
	var rows []forwardResult
	for sc.Scan() {
		var row forwardResult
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
	if len(rows) != 2 || len(rows[0].OK.Steps) != 9 || len(rows[1].OK.Steps) != 5 {
		t.Fatalf("unexpected DNS-forward result shape: rows=%d first=%d second=%d", len(rows), len(rows[0].OK.Steps), len(rows[1].OK.Steps))
	}

	first := rows[0].OK.Steps
	if len(first[0].Answers) != 1 || !strings.Contains(first[0].Answers[0], "192.0.2.1") {
		t.Fatalf("upstream A response = %v", first[0].Answers)
	}
	if len(first[1].Answers) != 1 || !strings.Contains(first[1].Answers[0], "0.0.0.0") {
		t.Fatalf("blocked request = %v", first[1].Answers)
	}
	if len(first[2].Answers) != 1 || !strings.Contains(first[2].Answers[0], "0.0.0.0") {
		t.Fatalf("blocked CNAME target = %v", first[2].Answers)
	}
	if len(first[3].Answers) != 1 || !strings.Contains(first[3].Answers[0], "10.0.0.50") {
		t.Fatalf("local DHCP A = %v", first[3].Answers)
	}
	if len(first[4].Answers) != 1 || !strings.Contains(first[4].Answers[0], "laptop.lan.") {
		t.Fatalf("local DHCP PTR = %v", first[4].Answers)
	}
	if len(first[5].Answers) != 1 || !strings.Contains(first[5].Answers[0], "64:ff9b::c000:209") {
		t.Fatalf("DNS64 answer = %v", first[5].Answers)
	}
	if len(first[6].Answers) != 1 || !strings.Contains(first[6].Answers[0], "SVCB") {
		t.Fatalf("DDR answer = %v", first[6].Answers)
	}
	if first[7].RCode != 4 {
		t.Fatalf("RefuseAny rcode = %d, want NOTIMP (4)", first[7].RCode)
	}
	if !first[8].BlockedClient || first[8].BlockedRule != "192.0.2.200" {
		t.Fatalf("blocked client result = %+v", first[8])
	}

	second := rows[1].OK.Steps
	if len(second[0].Answers) != 0 || second[0].RCode != 0 {
		t.Fatalf("AAAA disabled early finish = %+v", second[0])
	}
	if second[1].RCode != 3 || second[2].RCode != 3 {
		t.Fatalf("Mozilla/DHCP early finishes = %+v, %+v", second[1], second[2])
	}
	if !strings.Contains(rows[0].OK.QueryLog, "blocked.test") || strings.Contains(rows[1].OK.QueryLog, "use-application-dns.net") || strings.Contains(rows[1].OK.QueryLog, "laptop.lan") {
		t.Fatalf("querylog did not reflect completed versus early-finished requests")
	}
}
