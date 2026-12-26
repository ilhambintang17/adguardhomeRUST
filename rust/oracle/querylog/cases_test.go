package querylogoracle_test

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

type searchResult struct {
	Data []struct {
		Question struct {
			Name string `json:"name"`
		} `json:"question"`
		ClientInfo struct {
			Name string `json:"name"`
		} `json:"client_info"`
		Reason string `json:"reason"`
	} `json:"data"`
}

func runQueryLogCases(t *testing.T) (rows []resultEnvelope) {
	t.Helper()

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
	return rows
}

func decodeSearch(t *testing.T, raw json.RawMessage) (res searchResult) {
	t.Helper()
	if err := json.Unmarshal(raw, &res); err != nil {
		t.Fatalf("decoding querylog search result: %v", err)
	}
	return res
}

func TestQueryLogRuntimeCases(t *testing.T) {
	rows := runQueryLogCases(t)
	if len(rows) != 6 {
		t.Fatalf("got %d querylog cases, want 6", len(rows))
	}

	page := decodeSearch(t, rows[0].OK.Steps[3].OK)
	if len(page.Data) != 2 || page.Data[0].Question.Name != "second.example" {
		t.Fatalf("limit/offset page = %+v", page.Data)
	}
	clientSearch := decodeSearch(t, rows[0].OK.Steps[4].OK)
	if len(clientSearch.Data) != 2 || clientSearch.Data[0].Question.Name != "third.example" || clientSearch.Data[1].Question.Name != "first.example" || clientSearch.Data[0].ClientInfo.Name != "client-client-1" {
		t.Fatalf("client search = %+v", clientSearch.Data)
	}

	disabled := decodeSearch(t, rows[1].OK.Steps[2].OK)
	if len(disabled.Data) != 0 {
		t.Fatalf("disabled querylog returned %d entries", len(disabled.Data))
	}

	legacy := decodeSearch(t, rows[2].OK.Steps[0].OK)
	if len(legacy.Data) != 1 || legacy.Data[0].Question.Name != "legacy.example" || legacy.Data[0].Reason != "RewriteEtcHosts" {
		t.Fatalf("backward-compatible decode = %+v", legacy.Data)
	}

	wantLog := []bool{true, false, false, false, false, false}
	for i, want := range wantLog {
		var got bool
		if err := json.Unmarshal(rows[3].OK.Steps[i].OK, &got); err != nil {
			t.Fatalf("decoding should_log result %d: %v", i, err)
		}
		if got != want {
			t.Fatalf("should_log result %d = %t, want %t", i, got, want)
		}
	}

	reasonSearch := decodeSearch(t, rows[4].OK.Steps[2].OK)
	if len(reasonSearch.Data) != 1 || reasonSearch.Data[0].Question.Name != "blocked.example" || reasonSearch.Data[0].Reason != "FilteredBlackList" {
		t.Fatalf("filtering reason search = %+v", reasonSearch.Data)
	}

	fileDisabled := decodeSearch(t, rows[5].OK.Steps[3].OK)
	if len(fileDisabled.Data) != 2 || fileDisabled.Data[0].Question.Name != "third.example" || fileDisabled.Data[1].Question.Name != "second.example" {
		t.Fatalf("file-disabled in-memory search = %+v", fileDisabled.Data)
	}
}
