package main

import (
	"encoding/hex"
	"path/filepath"
	"testing"
)

func TestSparseOverflowBucketEntryAtFarOffset(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sparse.db")
	got, err := dbSparseOverflow([]string{
		hex.EncodeToString([]byte(path)),
		hex.EncodeToString([]byte("131072")),
		hex.EncodeToString([]byte("268435456")),
	})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bucket b key k value v\n" {
		t.Fatalf("sparse oracle result = %q", got)
	}
}

func TestOverlappingLeafEntryRanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overlapping.db")
	got, err := dbOverlappingRanges([]string{hex.EncodeToString([]byte(path))})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "b k v\nc k w\n" {
		t.Fatalf("overlapping oracle result = %q", got)
	}
}
