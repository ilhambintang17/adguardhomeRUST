package main

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"hash/fnv"
	"io"
	"os"
	"strconv"
	"strings"
	"time"

	"go.etcd.io/bbolt"
)

func open(path string) (db *bbolt.DB, err error) {
	return bbolt.Open(path, 0o600, &bbolt.Options{Timeout: time.Second})
}

// value makes the value of a put from its length and seed.
func value(n, seed uint64) (v []byte) {
	v = make([]byte, n)
	for i := range v {
		v[i] = byte(seed + uint64(i)*7)
	}

	return v
}

// dbApply runs a script on the database and returns one status line for each
// operation.
func dbApply(a []string) (res []byte, err error) {
	db, err := open(string(unhex(a[0])))
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	out := &strings.Builder{}
	var tx *bbolt.Tx
	for _, line := range strings.Split(string(unhex(a[1])), "\n") {
		f := strings.Split(line, " ")
		var opErr error
		switch f[0] {
		case "":
			continue
		case "begin":
			tx, opErr = db.Begin(true)
		case "commit":
			opErr = tx.Commit()
		case "rollback":
			opErr = tx.Rollback()
		case "mk":
			_, opErr = tx.CreateBucketIfNotExists(unhex(f[1]))
		case "rm":
			opErr = tx.DeleteBucket(unhex(f[1]))
		case "put", "del", "get":
			b := tx.Bucket(unhex(f[1]))
			switch {
			case b == nil:
				opErr = fmt.Errorf("bucket not found")
			case f[0] == "put":
				opErr = b.Put(unhex(f[2]), value(num(f[3]), num(f[4])))
			case f[0] == "del":
				opErr = b.Delete(unhex(f[2]))
			default:
				v := b.Get(unhex(f[2]))
				fmt.Fprintf(out, "%t %x ", v != nil, v)
			}
		default:
			panic(line)
		}

		if opErr != nil {
			fmt.Fprintln(out, opErr)
		} else {
			fmt.Fprintln(out, "ok")
		}
	}

	return []byte(out.String()), nil
}

// dbDump checks the database and returns everything in it.
func dbDump(a []string) (res []byte, err error) {
	db, err := open(string(unhex(a[0])))
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	out := &strings.Builder{}
	err = db.View(func(tx *bbolt.Tx) (err error) {
		for cerr := range tx.Check() {
			err = fmt.Errorf("check: %w", cerr)
		}
		if err != nil {
			return err
		}

		return tx.ForEach(func(name []byte, b *bbolt.Bucket) (err error) {
			fmt.Fprintf(out, "%x\n", name)

			return b.ForEach(func(k, v []byte) (err error) {
				fmt.Fprintf(out, " %x %x\n", k, v)

				return nil
			})
		})
	})

	return []byte(out.String()), err
}

// dbNested makes a database with buckets in buckets and a sequence.
func dbNested(a []string) (res []byte, err error) {
	db, err := open(string(unhex(a[0])))
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()

	return nil, db.Update(func(tx *bbolt.Tx) (err error) {
		b, err := tx.CreateBucketIfNotExists([]byte("outer"))
		if err != nil {
			return err
		}
		for i := range 300 {
			c, cerr := b.CreateBucketIfNotExists(fmt.Appendf(nil, "in%04d", i))
			if cerr != nil {
				return cerr
			}
			if err = c.Put([]byte("k"), value(uint64(i*40), 1)); err != nil {
				return err
			}
		}

		return b.SetSequence(77)
	})
}

// dbRepage copies a flat stats database to a Go-written bbolt file with the
// requested page size.  Stats fixtures contain only top-level unit buckets.
func dbRepage(a []string) (res []byte, err error) {
	sourcePath, targetPath := string(unhex(a[0])), string(unhex(a[1]))
	pageSize, err := strconv.Atoi(string(unhex(a[2])))
	if err != nil {
		return nil, err
	}

	source, err := bbolt.Open(sourcePath, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() { _ = source.Close() }()

	target, err := bbolt.Open(targetPath, 0o600, &bbolt.Options{PageSize: pageSize})
	if err != nil {
		return nil, err
	}
	defer func() { _ = target.Close() }()

	err = source.View(func(src *bbolt.Tx) (err error) {
		return target.Update(func(dst *bbolt.Tx) (err error) {
			return src.ForEach(func(name []byte, bucket *bbolt.Bucket) (err error) {
				out, err := dst.CreateBucketIfNotExists(name)
				if err != nil {
					return err
				}
				if err = out.SetSequence(bucket.Sequence()); err != nil {
					return err
				}

				return bucket.ForEach(func(key, value []byte) (err error) {
					if value == nil {
						return fmt.Errorf("unexpected nested bucket %q in stats fixture", name)
					}

					return out.Put(key, value)
				})
			})
		})
	})

	return nil, err
}

// dbSparseOverflow writes a Go-readable database whose empty root leaf claims
// a sparse overflow span.  It exercises readers without allocating that span.
func dbSparseOverflow(a []string) (res []byte, err error) {
	path := string(unhex(a[0]))
	overflow, err := strconv.ParseUint(string(unhex(a[1])), 10, 32)
	if err != nil {
		return nil, err
	}
	var keyOffset uint64
	if len(a) > 2 {
		keyOffset, err = strconv.ParseUint(string(unhex(a[2])), 10, 32)
		if err != nil {
			return nil, err
		}
	}
	if overflow == 0 {
		return nil, fmt.Errorf("overflow must be positive")
	}

	const pageSize = uint64(4096)
	const rootPageID = uint64(2)
	pgid := rootPageID + overflow + 1
	if keyOffset != 0 {
		pgid++
		if keyOffset < 32 || keyOffset+17 > (overflow+1)*pageSize {
			return nil, fmt.Errorf("bucket entry is outside the root span")
		}
	}
	if pgid > uint64(1<<63-1)/pageSize {
		return nil, fmt.Errorf("sparse file is too large")
	}
	if err := writeSparseOverflow(path, pageSize, rootPageID, overflow, pgid, keyOffset); err != nil {
		return nil, err
	}

	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := db.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	if keyOffset == 0 {
		err = db.View(func(tx *bbolt.Tx) error {
			count := 0
			if err := tx.ForEach(func(_ []byte, _ *bbolt.Bucket) error {
				count++
				return nil
			}); err != nil {
				return err
			}
			if count != 0 {
				return fmt.Errorf("expected an empty root, got %d buckets", count)
			}
			return nil
		})
	} else {
		err = db.View(func(tx *bbolt.Tx) error {
			bucket := tx.Bucket([]byte("b"))
			if bucket == nil {
				return fmt.Errorf("missing bucket b")
			}
			if got := bucket.Get([]byte("k")); !bytes.Equal(got, []byte("v")) {
				return fmt.Errorf("bucket b key k: got %x, want 76", got)
			}
			return nil
		})
	}
	if err != nil {
		return nil, err
	}

	if keyOffset != 0 {
		return []byte("bucket b key k value v\n"), nil
	}

	return []byte("empty root\n"), nil
}

// dbSparseUnrelatedValue writes a Go-readable sparse leaf with a small bucket
// and an unrelated 512 MiB value. A lookup in the bucket should not read that
// value.
func dbSparseUnrelatedValue(a []string) (res []byte, err error) {
	return dbSparseUnrelatedValueWithFreelist(a, true)
}

func dbSparseUnrelatedNoFreelistValue(a []string) (res []byte, err error) {
	return dbSparseUnrelatedValueWithFreelist(a, false)
}

func dbSparseUnrelatedValueWithFreelist(a []string, withFreelist bool) (res []byte, err error) {
	path := string(unhex(a[0]))
	if err := writeSparseUnrelatedValue(path, withFreelist); err != nil {
		return nil, err
	}

	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := db.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	err = db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("b"))
		if bucket == nil {
			return fmt.Errorf("missing bucket b")
		}
		if got := bucket.Get([]byte("k")); !bytes.Equal(got, []byte("v")) {
			return fmt.Errorf("bucket b key k: got %x, want 76", got)
		}

		return nil
	})

	return []byte("bucket b key k value v\n"), err
}

func dbSparseBucketNoFreelistValue(a []string) (res []byte, err error) {
	path := string(unhex(a[0]))
	if err := writeSparseBucketNoFreelistValue(path); err != nil {
		return nil, err
	}

	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := db.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	err = db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("b"))
		if bucket == nil {
			return fmt.Errorf("missing bucket b")
		}
		if got := bucket.Get([]byte("k")); !bytes.Equal(got, []byte("v")) {
			return fmt.Errorf("bucket b key k: got %x, want 76", got)
		}

		return nil
	})

	return []byte("bucket b key k value v\n"), err
}

// writeSparseBucketNoFreelistValue puts a 512 MiB sparse value under a
// bucket-flagged root leaf entry. Go opens the non-inline bucket from its
// 16-byte header and never needs the remaining bytes to read bucket b.
func writeSparseBucketNoFreelistValue(path string) error {
	const (
		pageSize    = uint64(4096)
		rootID      = uint64(2)
		valueSize   = uint64(512 << 20)
		bucketKeyAt = uint64(48)
		bucketValAt = uint64(49)
		largeKeyAt  = uint64(65)
		largeValAt  = uint64(66)
	)

	rootSpanBytes := largeValAt + valueSize
	rootPages := (rootSpanBytes + pageSize - 1) / pageSize
	bucketRootID := rootID + rootPages
	largeBucketRootID := bucketRootID + 1
	pgid := largeBucketRootID + 1

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(pgid * pageSize)); err != nil {
		return err
	}
	writeAt := func(data []byte, offset int64) error {
		n, err := f.WriteAt(data, offset)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}

	root := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(root[0:], rootID)
	binary.LittleEndian.PutUint16(root[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(root[10:], 2)
	binary.LittleEndian.PutUint32(root[12:], uint32(rootPages-1))
	// Bucket "b" has a one-key child page.
	root[16] = 1 // Bucket entry.
	binary.LittleEndian.PutUint32(root[20:], uint32(bucketKeyAt-16))
	binary.LittleEndian.PutUint32(root[24:], 1)
	binary.LittleEndian.PutUint32(root[28:], 16)
	root[bucketKeyAt] = 'b'
	binary.LittleEndian.PutUint64(root[bucketValAt:], bucketRootID)
	// The bucket-flagged value for "z" is sparse after its bucket header.
	binary.LittleEndian.PutUint32(root[32:], 1)
	binary.LittleEndian.PutUint32(root[36:], uint32(largeKeyAt-32))
	binary.LittleEndian.PutUint32(root[40:], 1)
	binary.LittleEndian.PutUint32(root[44:], uint32(valueSize))
	root[largeKeyAt] = 'z'
	binary.LittleEndian.PutUint64(root[largeValAt:], largeBucketRootID)
	if err := writeAt(root, int64(rootID*pageSize)); err != nil {
		return err
	}

	bucket := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(bucket[0:], bucketRootID)
	binary.LittleEndian.PutUint16(bucket[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(bucket[10:], 1)
	binary.LittleEndian.PutUint32(bucket[20:], 16)
	binary.LittleEndian.PutUint32(bucket[24:], 1)
	binary.LittleEndian.PutUint32(bucket[28:], 1)
	copy(bucket[32:], []byte("kv"))
	if err := writeAt(bucket, int64(bucketRootID*pageSize)); err != nil {
		return err
	}

	largeBucket := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(largeBucket[0:], largeBucketRootID)
	binary.LittleEndian.PutUint16(largeBucket[8:], 0x02) // Empty leaf page.
	if err := writeAt(largeBucket, int64(largeBucketRootID*pageSize)); err != nil {
		return err
	}

	for id := uint64(0); id < 2; id++ {
		page := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(page[0:], id)
		binary.LittleEndian.PutUint16(page[8:], 0x04) // Meta page.
		meta := page[16:]
		binary.LittleEndian.PutUint32(meta[0:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(meta[4:], 2)
		binary.LittleEndian.PutUint32(meta[8:], uint32(pageSize))
		binary.LittleEndian.PutUint64(meta[16:], rootID)
		binary.LittleEndian.PutUint64(meta[32:], ^uint64(0)) // NO_FREELIST.
		binary.LittleEndian.PutUint64(meta[40:], pgid)
		binary.LittleEndian.PutUint64(meta[48:], id)
		h := fnv.New64a()
		_, _ = h.Write(meta[:56])
		binary.LittleEndian.PutUint64(meta[56:], h.Sum64())
		if err := writeAt(page, int64(id*pageSize)); err != nil {
			return err
		}
	}

	return f.Sync()
}

func writeSparseUnrelatedValue(path string, withFreelist bool) error {
	const (
		pageSize     = uint64(4096)
		rootID       = uint64(2)
		valueSize    = uint64(512 << 20)
		rootTableEnd = uint64(16 + 2*16)
	)

	const rootSpanBytes = rootTableEnd + 1 + 16 + 1 + valueSize
	const rootPages = (rootSpanBytes + pageSize - 1) / pageSize
	const bucketRootID = rootID + rootPages
	freelistID := ^uint64(0)
	pgid := bucketRootID + 1
	if withFreelist {
		freelistID = bucketRootID + 1
		pgid = freelistID + 1
	}

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(pgid * pageSize)); err != nil {
		return err
	}
	writeAt := func(data []byte, offset int64) error {
		n, err := f.WriteAt(data, offset)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}

	root := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(root[0:], rootID)
	binary.LittleEndian.PutUint16(root[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(root[10:], 2)
	binary.LittleEndian.PutUint32(root[12:], uint32(rootPages-1))
	// Bucket "b": key at byte 48, 16-byte bucket header after it.
	root[16] = 1 // Bucket entry.
	binary.LittleEndian.PutUint32(root[20:], 32)
	binary.LittleEndian.PutUint32(root[24:], 1)
	binary.LittleEndian.PutUint32(root[28:], 16)
	root[48] = 'b'
	binary.LittleEndian.PutUint64(root[49:], bucketRootID)
	// Key "z" follows the small bucket entry; its value is a sparse 512 MiB
	// range. The oracle lookup above only touches the first entry.
	binary.LittleEndian.PutUint32(root[36:], 33)
	binary.LittleEndian.PutUint32(root[40:], 1)
	binary.LittleEndian.PutUint32(root[44:], uint32(valueSize))
	root[65] = 'z'
	if err := writeAt(root, int64(rootID*pageSize)); err != nil {
		return err
	}

	child := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(child[0:], bucketRootID)
	binary.LittleEndian.PutUint16(child[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(child[10:], 1)
	binary.LittleEndian.PutUint32(child[20:], 16)
	binary.LittleEndian.PutUint32(child[24:], 1)
	binary.LittleEndian.PutUint32(child[28:], 1)
	copy(child[32:], []byte("kv"))
	if err := writeAt(child, int64(bucketRootID*pageSize)); err != nil {
		return err
	}

	if withFreelist {
		free := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(free[0:], freelistID)
		binary.LittleEndian.PutUint16(free[8:], 0x10) // Freelist page.
		if err := writeAt(free, int64(freelistID*pageSize)); err != nil {
			return err
		}
	}

	for id := uint64(0); id < 2; id++ {
		page := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(page[0:], id)
		binary.LittleEndian.PutUint16(page[8:], 0x04) // Meta page.
		meta := page[16:]
		binary.LittleEndian.PutUint32(meta[0:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(meta[4:], 2)
		binary.LittleEndian.PutUint32(meta[8:], uint32(pageSize))
		binary.LittleEndian.PutUint64(meta[16:], rootID)
		binary.LittleEndian.PutUint64(meta[32:], freelistID)
		binary.LittleEndian.PutUint64(meta[40:], pgid)
		binary.LittleEndian.PutUint64(meta[48:], id)
		h := fnv.New64a()
		_, _ = h.Write(meta[:56])
		binary.LittleEndian.PutUint64(meta[56:], h.Sum64())
		if err := writeAt(page, int64(id*pageSize)); err != nil {
			return err
		}
	}

	return f.Sync()
}

// dbOverlappingRanges writes and reads leaf entries whose valid byte ranges
// overlap inside the root page.  bbolt slices each descriptor independently.
func dbOverlappingRanges(a []string) (res []byte, err error) {
	path := string(unhex(a[0]))
	if err := writeOverlappingRanges(path); err != nil {
		return nil, err
	}

	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := db.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	out := &strings.Builder{}
	err = db.View(func(tx *bbolt.Tx) error {
		for _, tc := range []struct{ bucket, value string }{{"b", "v"}, {"c", "w"}} {
			bucket := tx.Bucket([]byte(tc.bucket))
			if bucket == nil {
				return fmt.Errorf("missing bucket %s", tc.bucket)
			}
			if got := bucket.Get([]byte("k")); !bytes.Equal(got, []byte(tc.value)) {
				return fmt.Errorf("bucket %s key k: got %x, want %x", tc.bucket, got, tc.value)
			}
			fmt.Fprintf(out, "%s k %s\n", tc.bucket, tc.value)
		}

		return nil
	})

	return []byte(out.String()), err
}

func writeOverlappingRanges(path string) error {
	const pageSize = uint64(4096)
	const rootID = uint64(2)
	const pgid = uint64(6)
	const bucketValueSize = 3000

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(pgid * pageSize)); err != nil {
		return err
	}
	writeAt := func(data []byte, offset int64) error {
		n, err := f.WriteAt(data, offset)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}

	root := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(root[0:], rootID)
	binary.LittleEndian.PutUint16(root[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(root[10:], 2)
	for i, item := range []struct {
		pos uint32
		key byte
		id  uint64
	}{
		{pos: 48, key: 'b', id: 3},
		{pos: 968, key: 'c', id: 4},
	} {
		at := 16 + i*16
		binary.LittleEndian.PutUint32(root[at:], 1) // Bucket entry.
		binary.LittleEndian.PutUint32(root[at+4:], item.pos)
		binary.LittleEndian.PutUint32(root[at+8:], 1)
		binary.LittleEndian.PutUint32(root[at+12:], uint32(bucketValueSize))
		keyAt := at + int(item.pos)
		root[keyAt] = item.key
		valueAt := keyAt + 1
		binary.LittleEndian.PutUint64(root[valueAt:], item.id)
	}
	// The `c` key and its bucket header are inside the `b` value.  Both
	// descriptors still end within the root page, but their combined byte count
	// exceeds one page.
	if err := writeAt(root, int64(rootID*pageSize)); err != nil {
		return err
	}

	for id, value := range map[uint64]byte{3: 'v', 4: 'w'} {
		child := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(child[0:], id)
		binary.LittleEndian.PutUint16(child[8:], 0x02) // Leaf page.
		binary.LittleEndian.PutUint16(child[10:], 1)
		binary.LittleEndian.PutUint32(child[20:], 16) // Key and value start at byte 32.
		binary.LittleEndian.PutUint32(child[24:], 1)
		binary.LittleEndian.PutUint32(child[28:], 1)
		copy(child[32:], []byte{'k', value})
		if err := writeAt(child, int64(id*pageSize)); err != nil {
			return err
		}
	}

	free := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(free[0:], 5)
	binary.LittleEndian.PutUint16(free[8:], 0x10) // Freelist page.
	if err := writeAt(free, 5*int64(pageSize)); err != nil {
		return err
	}

	for id := uint64(0); id < 2; id++ {
		page := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(page[0:], id)
		binary.LittleEndian.PutUint16(page[8:], 0x04) // Meta page.
		meta := page[16:]
		binary.LittleEndian.PutUint32(meta[0:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(meta[4:], 2)
		binary.LittleEndian.PutUint32(meta[8:], uint32(pageSize))
		binary.LittleEndian.PutUint64(meta[16:], rootID)
		binary.LittleEndian.PutUint64(meta[32:], 5)
		binary.LittleEndian.PutUint64(meta[40:], pgid)
		binary.LittleEndian.PutUint64(meta[48:], id)
		h := fnv.New64a()
		_, _ = h.Write(meta[:56])
		binary.LittleEndian.PutUint64(meta[56:], h.Sum64())
		if err := writeAt(page, int64(id*pageSize)); err != nil {
			return err
		}
	}

	return f.Sync()
}

// dbOverlappingAmplification writes the same large key/value range into every
// leaf descriptor.  Go keeps each result as a mapped slice instead of copying
// the shared bytes once per descriptor.
func dbOverlappingAmplification(a []string) (res []byte, err error) {
	path := string(unhex(a[0]))
	if err := writeOverlappingAmplification(path); err != nil {
		return nil, err
	}

	db, err := bbolt.Open(path, 0o600, &bbolt.Options{ReadOnly: true})
	if err != nil {
		return nil, err
	}
	defer func() {
		if closeErr := db.Close(); err == nil && closeErr != nil {
			err = closeErr
		}
	}()

	err = db.View(func(tx *bbolt.Tx) error {
		bucket := tx.Bucket([]byte("b"))
		if bucket == nil {
			return fmt.Errorf("missing bucket b")
		}
		key, value := bucket.Cursor().First()
		if string(key) != "k" || len(value) != 1<<20 || value[0] != 'x' || value[len(value)-1] != 'x' {
			return fmt.Errorf("first entry: key %q, value len %d", key, len(value))
		}
		return nil
	})

	return []byte("k 1048576 120\n"), err
}

func writeOverlappingAmplification(path string) error {
	const pageSize = uint64(4096)
	const rootID = uint64(2)
	const leafID = rootID + 1
	const count = uint64(1<<16 - 1)
	const valueSize = uint64(1 << 20)
	const bucketValueSize = uint64(16)

	rootKeyAt := uint64(32)
	leafTableEnd := uint64(16) + count*16
	leafSpanBytes := leafTableEnd + 1 + valueSize
	leafSpanPages := (leafSpanBytes + pageSize - 1) / pageSize
	pgid := leafID + leafSpanPages

	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(pgid * pageSize)); err != nil {
		return err
	}

	root := make([]byte, pageSize)
	binary.LittleEndian.PutUint64(root[0:], rootID)
	binary.LittleEndian.PutUint16(root[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(root[10:], 1)
	root[16] = 1 // Bucket entry.
	binary.LittleEndian.PutUint32(root[20:], uint32(rootKeyAt-16))
	binary.LittleEndian.PutUint32(root[24:], 1)
	binary.LittleEndian.PutUint32(root[28:], uint32(bucketValueSize))
	root[rootKeyAt] = 'b'
	binary.LittleEndian.PutUint64(root[rootKeyAt+1:], leafID)

	leaf := make([]byte, leafSpanPages*pageSize)
	binary.LittleEndian.PutUint64(leaf[0:], leafID)
	binary.LittleEndian.PutUint16(leaf[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint16(leaf[10:], uint16(count))
	binary.LittleEndian.PutUint32(leaf[12:], uint32(leafSpanPages-1))
	keyAt := int(leafTableEnd)
	for i := uint64(0); i < count; i++ {
		at := 16 + int(i*16)
		binary.LittleEndian.PutUint32(leaf[at+4:], uint32(keyAt-at))
		binary.LittleEndian.PutUint32(leaf[at+8:], 1)
		binary.LittleEndian.PutUint32(leaf[at+12:], uint32(valueSize))
	}
	leaf[keyAt] = 'k'
	for i := keyAt + 1; i < keyAt+1+int(valueSize); i++ {
		leaf[i] = 'x'
	}
	if _, err := f.WriteAt(root, int64(rootID*pageSize)); err != nil {
		return err
	}
	if _, err := f.WriteAt(leaf, int64(leafID*pageSize)); err != nil {
		return err
	}

	for id := uint64(0); id < 2; id++ {
		page := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(page[0:], id)
		binary.LittleEndian.PutUint16(page[8:], 0x04) // Meta page.
		meta := page[16:]
		binary.LittleEndian.PutUint32(meta[0:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(meta[4:], 2)
		binary.LittleEndian.PutUint32(meta[8:], uint32(pageSize))
		binary.LittleEndian.PutUint64(meta[16:], rootID)
		binary.LittleEndian.PutUint64(meta[32:], ^uint64(0)) // No freelist.
		binary.LittleEndian.PutUint64(meta[40:], pgid)
		binary.LittleEndian.PutUint64(meta[48:], id)
		h := fnv.New64a()
		_, _ = h.Write(meta[:56])
		binary.LittleEndian.PutUint64(meta[56:], h.Sum64())
		if _, err := f.WriteAt(page, int64(id*pageSize)); err != nil {
			return err
		}
	}

	return f.Sync()
}

func writeSparseOverflow(path string, pageSize, rootPageID, overflow, pgid, keyOffset uint64) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	if err := f.Truncate(int64(pgid * pageSize)); err != nil {
		return err
	}

	writeAt := func(data []byte, offset int64) error {
		n, err := f.WriteAt(data, offset)
		if err == nil && n != len(data) {
			return io.ErrShortWrite
		}
		return err
	}

	root := make([]byte, 16)
	if keyOffset != 0 {
		root = make([]byte, 32)
	}
	binary.LittleEndian.PutUint64(root[0:], rootPageID)
	binary.LittleEndian.PutUint16(root[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint32(root[12:], uint32(overflow))
	if keyOffset != 0 {
		binary.LittleEndian.PutUint16(root[10:], 1)
		binary.LittleEndian.PutUint32(root[16:], 1) // Bucket entry.
		binary.LittleEndian.PutUint32(root[20:], uint32(keyOffset-16))
		binary.LittleEndian.PutUint32(root[24:], 1)
		binary.LittleEndian.PutUint32(root[28:], 16)
	}
	if err := writeAt(root, int64(rootPageID*pageSize)); err != nil {
		return err
	}
	if keyOffset != 0 {
		childID := rootPageID + overflow + 1
		bucket := make([]byte, 16)
		binary.LittleEndian.PutUint64(bucket, childID)
		if err := writeAt([]byte("b"), int64(rootPageID*pageSize+keyOffset)); err != nil {
			return err
		}
		if err := writeAt(bucket, int64(rootPageID*pageSize+keyOffset+1)); err != nil {
			return err
		}

		child := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(child[0:], childID)
		binary.LittleEndian.PutUint16(child[8:], 0x02) // Leaf page.
		binary.LittleEndian.PutUint16(child[10:], 1)
		binary.LittleEndian.PutUint32(child[20:], 16) // Key and value start at byte 32.
		binary.LittleEndian.PutUint32(child[24:], 1)
		binary.LittleEndian.PutUint32(child[28:], 1)
		copy(child[32:], []byte("kv"))
		if err := writeAt(child, int64(childID*pageSize)); err != nil {
			return err
		}
	}

	for id := uint64(0); id < 2; id++ {
		page := make([]byte, pageSize)
		binary.LittleEndian.PutUint64(page[0:], id)
		binary.LittleEndian.PutUint16(page[8:], 0x04) // Meta page.
		meta := page[16:]
		binary.LittleEndian.PutUint32(meta[0:], 0xED0CDAED)
		binary.LittleEndian.PutUint32(meta[4:], 2)
		binary.LittleEndian.PutUint32(meta[8:], uint32(pageSize))
		binary.LittleEndian.PutUint64(meta[16:], rootPageID)
		binary.LittleEndian.PutUint64(meta[32:], ^uint64(0)) // No freelist.
		binary.LittleEndian.PutUint64(meta[40:], pgid)
		binary.LittleEndian.PutUint64(meta[48:], id)

		h := fnv.New64a()
		_, _ = h.Write(meta[:56])
		binary.LittleEndian.PutUint64(meta[56:], h.Sum64())
		if err := writeAt(page, int64(id*pageSize)); err != nil {
			return err
		}
	}

	return f.Sync()
}

// held is the database of dbHold.
var held *bbolt.DB

// dbHold opens the database and keeps its lock until dbRelease.
func dbHold(a []string) (res []byte, err error) {
	held, err = open(string(unhex(a[0])))

	return nil, err
}

func dbRelease(_ []string) (res []byte, err error) {
	return nil, held.Close()
}
