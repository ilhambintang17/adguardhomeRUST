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

func TestOverlappingLargeLeafEntryRanges(t *testing.T) {
	path := filepath.Join(t.TempDir(), "overlapping-large.db")
	got, err := dbOverlappingAmplification([]string{hex.EncodeToString([]byte(path))})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "k 1048576 120\n" {
		t.Fatalf("large overlapping oracle result = %q", got)
	}
}

func TestSparseUnrelatedLargeValueLookup(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrelated-large-value.db")
	got, err := dbSparseUnrelatedValue([]string{hex.EncodeToString([]byte(path))})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bucket b key k value v\n" {
		t.Fatalf("sparse unrelated-value result = %q", got)
	}
}

func TestSparseUnrelatedLargeValueNoFreelist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "unrelated-large-value-no-freelist.db")
	got, err := dbSparseUnrelatedNoFreelistValue([]string{hex.EncodeToString([]byte(path))})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bucket b key k value v\n" {
		t.Fatalf("sparse unrelated-value no-freelist result = %q", got)
	}
}

func TestSparseBucketValueNoFreelist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bucket-flagged-large-value.db")
	got, err := dbSparseBucketNoFreelistValue([]string{hex.EncodeToString([]byte(path))})
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "bucket b key k value v\n" {
		t.Fatalf("sparse bucket-value result = %q", got)
	}
}
