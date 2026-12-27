// Package golden runs one scope's cases.jsonl through the runtime oracle and
// compares the whole output with golden.jsonl.
package golden

import (
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"strings"
	"testing"
)

// Row is one decoded output line of the oracle.
type Row struct {
	OK  json.RawMessage `json:"ok"`
	Err string          `json:"err"`
}

// Run executes cases.jsonl of the current directory and requires every output
// line to be a success equal to the same line of golden.jsonl.  The db_file
// field is left out, since bbolt and gob bytes differ between runs.  Set
// ORACLE_REGEN=1 to rewrite golden.jsonl.
func Run(t *testing.T) (rows []Row) {
	t.Helper()

	input, err := os.ReadFile("cases.jsonl")
	if err != nil {
		t.Fatal(err)
	}

	var stdout, stderr bytes.Buffer
	cmd := exec.Command("go", "run", "../runtime")
	cmd.Stdin, cmd.Stdout, cmd.Stderr = bytes.NewReader(input), &stdout, &stderr
	cmd.Env = append(os.Environ(), "TMPDIR="+t.TempDir())
	if err = cmd.Run(); err != nil {
		t.Fatalf("running runtime oracle: %v\n%s", err, &stderr)
	}

	var got []string
	for line := range strings.Lines(stdout.String()) {
		var row Row
		if err = json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("decoding oracle output: %v", err)
		} else if row.Err != "" {
			t.Fatalf("runtime oracle error: %s", row.Err)
		}
		rows = append(rows, row)
		got = append(got, canonical(t, row.OK))
	}

	if n := strings.Count(string(input), "\n"); len(rows) != n {
		t.Fatalf("got %d output lines for %d cases", len(rows), n)
	}

	compare(t, got)

	return rows
}

// canonical re-encodes raw with sorted keys and without db_file.
func canonical(t *testing.T, raw json.RawMessage) (s string) {
	t.Helper()

	var v any
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	if err := dec.Decode(&v); err != nil {
		t.Fatalf("decoding ok value: %v", err)
	}
	if m, ok := v.(map[string]any); ok {
		delete(m, "db_file")
	}

	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}

	return string(b)
}

func compare(t *testing.T, got []string) {
	t.Helper()

	all := strings.Join(got, "\n") + "\n"
	if os.Getenv("ORACLE_REGEN") != "" {
		if err := os.WriteFile("golden.jsonl", []byte(all), 0o644); err != nil {
			t.Fatal(err)
		}

		return
	}

	want, err := os.ReadFile("golden.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	if all == string(want) {
		return
	}

	wantLines := strings.Split(string(want), "\n")
	for i, line := range got {
		if i >= len(wantLines) || line != wantLines[i] {
			t.Fatalf("output line %d differs from golden.jsonl:\n%s", i+1, line)
		}
	}
	t.Fatal("golden.jsonl has more lines than the output")
}
