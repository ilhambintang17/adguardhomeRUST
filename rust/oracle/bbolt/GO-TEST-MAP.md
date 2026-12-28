# bbolt Go test map

`TestOverlappingLargeLeafEntryRanges` calls `dbOverlappingAmplification`. The
oracle writes a Go-readable database whose bucket `b` has 65,535 leaf
descriptors sharing the same one-byte key and 1 MiB value range. Go opens the
file and checks key `k`, value length 1 MiB, and the first and last byte `x`.

The Rust counterpart is
`agh-bbolt/tests/db.rs::repeated_large_overlap_opens_under_a_bounded_address_space`.
Its 256 MiB child opens the same oracle file, checks bucket `b`, calls
`tx.get(b"b", b"k")`, and asserts the returned value length and both endpoint
bytes. This verifies the returned data as well as bounded database opening.

`dbSparseUnrelatedValue` adds a sparse root leaf with bucket `b` and an
unrelated 512 MiB value under key `z`. Go reads `b/k = v`; Rust's
`sparse_unrelated_large_value_lookup_uses_bounded_memory` performs the same
lookup in a 256 MiB child. Test-first evidence: the Go oracle passes, while
the Rust test on `59b86762` aborted when it attempted a 536,870,930-byte
allocation. After the lazy lookup fix, the exact test passes in 0.34 s,
including the bounded child. The Rust assertion covers both `tx.buckets()` and
`tx.get(b, k)`, so bucket listing also avoids loading the ordinary value.

`dbSparseUnrelatedNoFreelistValue` writes the same sparse database with the
meta freelist set to `NO_FREELIST`. The Go test verifies that Go reads
`b/k = v`; it passed with `go test -count=1 ./rust/oracle/bbolt`. Rust's
`sparse_unrelated_large_value_no_freelist_opens_under_a_bounded_address_space`
checks the same result in a 256 MiB child. This exercises `Db::open`'s free-page
rebuild as well as bucket listing and lookup, without allocating the unrelated
512 MiB value. RED evidence: before the open-time traversal fix, the child
aborted trying to allocate 536,870,930 bytes. After the fix, the exact test and
the all-targets suite passed. The traversal checks every branch-key and leaf
key/value range against the logical page span while reading contents only for
bucket values. The 601.15-second fuzz result preceded this final validation
change; fresh post-validation fuzz passed in 600.65 s: seed `2026122601`, 525
files, 1,112,148 script lines, 0 differences.

`dbSparseBucketNoFreelistValue` writes a Go-readable `NO_FREELIST` database
with bucket-flagged root entries `b` and `z`. The value for `z` is sparse and
512 MiB long; its first 16 bytes point to a valid empty bucket page. Go opens
the file and reads `b/k = v` without materializing the unrelated trailing
bytes. The Rust counterpart,
`agh-bbolt/tests/db.rs::sparse_bucket_value_no_freelist_opens_under_a_bounded_address_space`,
checks both bucket names and the same value in a 256 MiB child. Go fixture
passes. Rust RED on `4144539c` aborted at the 256 MiB limit trying to allocate
536,870,912 bytes; the exact GREEN passes after changing `walk_pages` to read
only bucket headers for disk-backed buckets and only inline descriptor tables
and nested bucket headers for inline buckets. Package all-targets passes (9
unit, 21 DB, 4 gob, 1 ignored), as do fmt check, Clippy `-D warnings`, and
AArch64 check. Fresh file-script differential fuzz on source commit `fab1f33a`
passes in 609.43 s: seed `2026122601`, 503 files, 1,061,441 script lines,
0 differences/errors.

The disk lookup compares only branch/leaf key ranges needed for binary search,
then reads the selected key and value. Checked arithmetic and logical
page-span bounds remain for those accessed ranges, with no maximum value-size
cap. Bucket-name traversal avoids reading ordinary values and marks every page
in each overflow span for duplicate-page detection. bbolt v1.5.1's
`UnsafeByteSlice` does not check logical page bounds for malformed descriptors;
out-of-span corrupt files are rejected by Rust and are not treated as a
stable Go parity case.

Verification after the fix: `go test -count=1 ./rust/oracle/bbolt` passes (4
tests); `cargo test -p agh-bbolt --all-targets -- --nocapture` passes (9 unit,
19 DB, 4 gob, 1 ignored); Clippy with `-D warnings` and the aarch64 package
check pass. Post-fix file-script fuzz on source commit `629cd9d1` passes in
601.83 s: seed `2026122601`, 453 files, 959,301 script lines, 0 differences.

Run the oracle with `go test -count=1 ./rust/oracle/bbolt`. Run the Rust
regression with
`cargo test -p agh-bbolt --test db
repeated_large_overlap_opens_under_a_bounded_address_space -- --exact
--nocapture`.
