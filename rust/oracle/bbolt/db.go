package main

import (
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
	if overflow == 0 {
		return nil, fmt.Errorf("overflow must be positive")
	}

	const pageSize = uint64(4096)
	const rootPageID = uint64(2)
	pgid := rootPageID + overflow + 1
	if pgid > uint64(1<<63-1)/pageSize {
		return nil, fmt.Errorf("sparse file is too large")
	}
	if err := writeSparseOverflow(path, pageSize, rootPageID, overflow, pgid); err != nil {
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
	if err != nil {
		return nil, err
	}

	return []byte("empty root\n"), nil
}

func writeSparseOverflow(path string, pageSize, rootPageID, overflow, pgid uint64) error {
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
	binary.LittleEndian.PutUint64(root[0:], rootPageID)
	binary.LittleEndian.PutUint16(root[8:], 0x02) // Leaf page.
	binary.LittleEndian.PutUint32(root[12:], uint32(overflow))
	if err := writeAt(root, int64(rootPageID*pageSize)); err != nil {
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
