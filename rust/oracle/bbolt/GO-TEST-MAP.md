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

Run the oracle with `go test -count=1 ./rust/oracle/bbolt`. Run the Rust
regression with
`cargo test -p agh-bbolt --test db
repeated_large_overlap_opens_under_a_bounded_address_space -- --exact
--nocapture`.
