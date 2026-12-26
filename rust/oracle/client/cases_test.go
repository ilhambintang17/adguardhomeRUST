package clientoracle_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

func TestClientRuntimeCases(t *testing.T) {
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
	var rows []map[string]any
	for sc.Scan() {
		var row map[string]any
		if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
			t.Fatalf("decoding oracle output: %v", err)
		}
		if row["err"] != nil {
			t.Fatalf("runtime oracle error: %v", row["err"])
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if len(rows) != 4 {
		t.Fatalf("got %d client cases, want 4", len(rows))
	}

	steps := rows[0]["ok"].(map[string]any)["steps"].([]any)
	settings := steps[1].(map[string]any)["ok"].(map[string]any)
	if settings["client_name"] != "kid-tablet" || settings["filtering"] != true || settings["parental"] != true || settings["blocked_services"] != true {
		t.Fatalf("per-client settings = %v", settings)
	}
	if got := steps[2].(map[string]any)["err"].(string); !strings.Contains(got, `same IP "192.0.2.10"`) {
		t.Fatalf("duplicate-IP conflict = %q", got)
	}
	updated := steps[5].(map[string]any)["ok"].(map[string]any)
	if updated["name"] != "kid-updated" {
		t.Fatalf("updated client = %v", updated["name"])
	}

	sources := rows[1]["ok"].(map[string]any)["runtime"].([]any)
	if len(sources) != 2 || sources[0].(map[string]any)["source"] != "DHCP" || sources[1].(map[string]any)["source"] != "ARP" {
		t.Fatalf("runtime sources = %v", sources)
	}
	whois := rows[1]["ok"].(map[string]any)["steps"].([]any)[3].(map[string]any)["ok"].(map[string]any)
	if info := whois["info"].(map[string]any); info["orgname"] != "Example Networks" {
		t.Fatalf("WHOIS parse = %v", info)
	}

	cidrSteps := rows[2]["ok"].(map[string]any)["steps"].([]any)
	if got := cidrSteps[0].(map[string]any)["err"].(string); !strings.Contains(got, "same subnet") {
		t.Fatalf("duplicate-CIDR conflict = %q", got)
	}
	redirect := rows[3]["ok"].(map[string]any)["steps"].([]any)[0].(map[string]any)["ok"].(map[string]any)
	if info := redirect["info"].(map[string]any); info["orgname"] != "Redirected Registry" {
		t.Fatalf("WHOIS redirect = %v", info)
	}
}
