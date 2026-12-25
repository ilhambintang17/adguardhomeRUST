package main

import (
	"fmt"
	"strings"
	"time"

	"github.com/AdguardTeam/golibs/cache/bytecache"
	"github.com/bluele/gcache"
	"github.com/c2h5oh/datasize"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"byte_cache": useByteCache,
		"lru_cache":  useLRUCache,
	})
}

// useByteCache runs a script and returns its results.  The arguments are the
// maximum size, the maximum size of an element, the maximum number of elements,
// and groups of three: the operation, the key, and the value.
func useByteCache(a args) (res string, err error) {
	c := bytecache.NewDefault(&bytecache.DefaultConfig{
		MaxSize:        datasize.ByteSize(a.int(0)),
		MaxElementSize: datasize.ByteSize(a.int(1)),
		MaxCount:       uint64(a.int(2)),
	})

	sb := &strings.Builder{}
	for i := 3; i < len(a); i += 3 {
		k, v := a[i+1], a[i+2]
		switch op := a.str(i); op {
		case "set":
			c.Set(k, v)
		case "get":
			val, ok := c.Get(k)
			_, _ = fmt.Fprintf(sb, "%q %v;", val, ok)
		case "del":
			c.Del(k)
		case "clear":
			c.Clear()
		default:
			panic(op)
		}

		s := c.Stats()
		_, _ = fmt.Fprintf(sb, "%d %d %d %d\n", uint64(s.Size), s.Count, s.Hit, s.Miss)
	}

	return sb.String(), nil
}

// useLRUCache is like useByteCache, but the only limit is the number of
// elements.
func useLRUCache(a args) (res string, err error) {
	c := gcache.New(int(a.int(0))).LRU().Build()

	sb := &strings.Builder{}
	for i := 1; i < len(a); i += 3 {
		k, v := a.str(i+1), a.str(i+2)
		switch op := a.str(i); op {
		case "set":
			_ = c.Set(k, v)
		case "set_long":
			_ = c.SetWithExpire(k, v, time.Hour)
		case "set_expired":
			_ = c.SetWithExpire(k, v, 0)

			// Make sure that it has expired.
			for start := time.Now(); !time.Now().After(start); {
			}
		case "get":
			val, getErr := c.Get(k)
			_, _ = fmt.Fprintf(sb, "%v %v\n", val, getErr)
		case "has":
			_, _ = fmt.Fprintf(sb, "%v\n", c.Has(k))
		default:
			panic(op)
		}
	}

	return sb.String(), nil
}
