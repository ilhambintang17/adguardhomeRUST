package filteringoracle_test

import (
	"bufio"
	"bytes"
	"encoding/json"
	"os"
	"os/exec"
	"testing"
)

func TestFilterCheckRuntimeCases(t *testing.T) {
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

	wantReasons := []string{
		"FilteredBlackList",
		"FilteredBlackList",
		"NotFilteredWhiteList",
		"FilteredParental",
		"FilteredSafeBrowsing",
		"FilteredSafeSearch",
		"Rewrite",
		"RewriteRule",
		"FilteredBlockedService",
	}
	sc := bufio.NewScanner(bytes.NewReader(output))
	for i, want := range wantReasons {
		if !sc.Scan() {
			t.Fatalf("oracle output ended at case %d: %v", i, sc.Err())
		}
		var got struct {
			OK struct {
				Reason string `json:"reason"`
			} `json:"ok"`
			Err string `json:"err"`
		}
		if err := json.Unmarshal(sc.Bytes(), &got); err != nil {
			t.Fatalf("decoding case %d: %v", i, err)
		}
		if got.Err != "" || got.OK.Reason != want {
			t.Fatalf("case %d: got reason %q, error %q; want %q", i, got.OK.Reason, got.Err, want)
		}
	}
	if sc.Scan() {
		t.Fatal("oracle returned more cases than the corpus")
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
}
