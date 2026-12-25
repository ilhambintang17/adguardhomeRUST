// Command base is the oracle of the Rust crate agh-base.  It reads one JSON
// object per line, {"f": "<name>", "a": ["<hex>", ...]}, calls the Go function,
// and writes {"ok": "<hex>"} or {"err": "<hex>"}.  Arguments and results are
// hexadecimal, because Go strings may not be UTF-8.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"math"
	"os"
	"strconv"
	"strings"
)

// args are the arguments of a function.
type args [][]byte

func (a args) str(i int) (s string) { return string(a[i]) }

func (a args) int(i int) (n int) { return int(must(strconv.ParseInt(string(a[i]), 10, 64))) }

func (a args) uint(i int) (n uint64) { return must(strconv.ParseUint(string(a[i]), 10, 64)) }

func (a args) float(i int) (f float64) { return math.Float64frombits(a.uint(i)) }

func (a args) strs(from int) (s []string) {
	for _, b := range a[from:] {
		s = append(s, string(b))
	}

	return s
}

// funcs are the functions by name.
var funcs = map[string]func(a args) (res string, err error){}

func register(m map[string]func(a args) (res string, err error)) {
	for name, f := range m {
		funcs[name] = f
	}
}

func must[T any](v T, err error) (res T) {
	if err != nil {
		panic(err)
	}

	return v
}

// join makes one result from several values.  Bytes that are not UTF-8 become
// U+FFFD, since the port shows values as text.
func join(vals ...any) (s string) {
	sb := &strings.Builder{}
	for i, v := range vals {
		if i > 0 {
			sb.WriteByte('|')
		}
		_, _ = fmt.Fprint(sb, v)
	}

	return string([]rune(sb.String()))
}

func main() {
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

		a := args{}
		for _, h := range req.A {
			a = append(a, must(hex.DecodeString(h)))
		}

		f, ok := funcs[req.F]
		if !ok {
			log.Fatalf("no function %q", req.F)
		}

		res, err := f(a)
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
