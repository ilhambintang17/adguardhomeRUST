// Command bbolt is the oracle of the Rust crate agh-bbolt.  It reads one JSON
// object per line, {"f": "<name>", "a": ["<hex>", ...]}, and writes
// {"ok": "<hex>"} or {"err": "<hex>"}.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"runtime/debug"
)

var funcs = map[string]func(a []string) (res []byte, err error){
	"apply":                       dbApply,
	"dump":                        dbDump,
	"hold":                        dbHold,
	"nested":                      dbNested,
	"amplify":                     dbOverlappingAmplification,
	"overlap":                     dbOverlappingRanges,
	"repage":                      dbRepage,
	"sparse":                      dbSparseOverflow,
	"sparse_unrelated":            dbSparseUnrelatedValue,
	"sparse_unrelated_nofreelist": dbSparseUnrelatedNoFreelistValue,
	"sparse_bucket_nofreelist":    dbSparseBucketNoFreelistValue,
	"release":                     dbRelease,
	"dec":                         gobDecode,
	"enc":                         gobEncode,
	"samples":                     gobSamples,
}

func must[T any](v T, err error) (res T) {
	if err != nil {
		panic(err)
	}

	return v
}

func unhex(s string) (b []byte) { return must(hex.DecodeString(s)) }

// call turns a panic into an error, since AdGuard Home recovers as well.
func call(name string, a []string) (res []byte, err error) {
	defer func() {
		if v := recover(); v != nil {
			err = fmt.Errorf("panic: %v", v)
		}
	}()

	return funcs[name](a)
}

func main() {
	debug.SetMemoryLimit(1 << 30)

	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriterSize(os.Stdout, 1<<20)

	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			break
		}

		var req struct {
			F string   `json:"f"`
			A []string `json:"a"`
		}
		if err = json.Unmarshal(line, &req); err != nil {
			log.Fatalf("bad request %q: %s", line, err)
		}

		res, err := call(req.F, req.A)
		if err != nil {
			_, _ = fmt.Fprintf(out, "{\"err\":\"%x\"}\n", err.Error())
		} else {
			_, _ = fmt.Fprintf(out, "{\"ok\":\"%x\"}\n", res)
		}

		if in.Buffered() == 0 {
			_ = out.Flush()
		}
	}

	_ = out.Flush()
}
