package main

import "testing"

func TestBootstrapTimeout(t *testing.T) {
	result, err := runScript(script{Mode: "bootstrap_timeout", TimeoutMillis: 100})
	if err != nil {
		t.Fatal(err)
	}
	if len(result.Replies) != 10 {
		t.Fatalf("got %d bootstrap replies, want 10", len(result.Replies))
	}
	for i, reply := range result.Replies {
		if reply != "timeout" {
			t.Errorf("reply %d is %q, want timeout", i, reply)
		}
	}
}
