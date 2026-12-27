package querylogoracle_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"testing"
)

// TestQueryLogDefaultFileScanLimit drives the public querylog HTTP handler
// through the runtime oracle with a local, deterministic file fixture.
func TestQueryLogDefaultFileScanLimit(t *testing.T) {
	const fillerCount = 50_100
	var file bytes.Buffer
	writeEntry := func(host string, sec int) {
		t.Helper()
		_, err := fmt.Fprintf(&file,
			`{"IP":"192.0.2.1","T":"2099-01-01T%02d:%02d:%02dZ","QH":%q,"QT":"A","QC":"IN","Result":{"IPList":[],"Reason":10},"Elapsed":0}`+"\n",
			sec/3600, (sec/60)%60, sec%60, host,
		)
		if err != nil {
			t.Fatal(err)
		}
	}
	writeEntry("oldest-marker.example", 0)
	for i := range fillerCount {
		writeEntry(fmt.Sprintf("filler-%04d.example", i), i+1)
	}

	input, err := json.Marshal(map[string]any{
		"op": "querylog_script",
		"querylog": map[string]any{
			"rotation_hours": 8760,
			"mem_size":       1,
			"enabled":        true,
			"file_enabled":   true,
			"file_json":      file.Bytes(),
			"steps": []any{
				map[string]any{"op": "search", "query": "search=oldest-marker"},
				// Positive controls: a recent row is found under the default
				// cap, and limit lifts the cap so the oldest row is found.
				map[string]any{"op": "search", "query": "search=filler-50099"},
				map[string]any{"op": "search", "query": "search=oldest-marker&limit=10"},
				map[string]any{"op": "shutdown"},
			},
		},
	})
	if err != nil {
		t.Fatal(err)
	}
	cmd := exec.Command("go", "run", "../runtime")
	cmd.Stdin = bytes.NewReader(append(input, '\n'))
	cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
	output, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("running runtime oracle: %v\n%s", err, output)
	}

	sc := bufio.NewScanner(bytes.NewReader(output))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	if !sc.Scan() {
		t.Fatalf("missing oracle output: %v", sc.Err())
	}
	var row struct {
		Err string `json:"err"`
		OK  struct {
			Steps []struct {
				Err string          `json:"err"`
				OK  json.RawMessage `json:"ok"`
			} `json:"steps"`
		} `json:"ok"`
	}
	if err := json.Unmarshal(sc.Bytes(), &row); err != nil {
		t.Fatal(err)
	}
	if row.Err != "" || len(row.OK.Steps) != 4 {
		t.Fatalf("unexpected file scan result: %+v", row)
	}
	names := func(i int) (res []string) {
		t.Helper()

		var search struct {
			Data []struct {
				Question struct {
					Name string `json:"name"`
				} `json:"question"`
			} `json:"data"`
		}
		if row.OK.Steps[i].Err != "" {
			t.Fatalf("search %d: %s", i, row.OK.Steps[i].Err)
		}
		if err := json.Unmarshal(row.OK.Steps[i].OK, &search); err != nil {
			t.Fatal(err)
		}
		for _, entry := range search.Data {
			res = append(res, entry.Question.Name)
		}

		return res
	}
	if got := names(0); len(got) != 0 {
		t.Fatalf("default scan reached the oldest entry after %d newer records: %q", fillerCount, got)
	}
	if got := names(1); !slices.Equal(got, []string{"filler-50099.example"}) {
		t.Fatalf("recent entry search = %q", got)
	}
	if got := names(2); !slices.Equal(got, []string{"oldest-marker.example"}) {
		t.Fatalf("uncapped search = %q", got)
	}
}
