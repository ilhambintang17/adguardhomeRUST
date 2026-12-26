// Command os is the oracle of the Rust crate agh-os.  It reads one JSON object
// per line, {"f": "<name>", "a": ["<hex>", ...]}, calls the Go function, and
// writes {"ok": "<hex>"} or {"err": "<hex>"}.  Arguments and results are
// hexadecimal, because Go strings may not be UTF-8.
//
// Build it with -tags=osusergo -ldflags=-checklinkname=0, since it calls
// unexported functions of the package os/user.
package main

import (
	"bufio"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
)

// args are the arguments of a function.
type args [][]byte

func (a args) str(i int) (s string) { return string(a[i]) }

func (a args) int(i int) (n int64) { return must(strconv.ParseInt(string(a[i]), 10, 64)) }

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

// valid replaces the bytes that are not UTF-8 with U+FFFD, since the port shows
// values as text.
func valid(s string) (res string) { return string([]rune(s)) }

func main() {
	// A failed rename of renameio leaves its temporary file behind.
	_ = os.Setenv("TMPDIR", tempDir)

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
			_, _ = fmt.Fprintf(out, "{\"err\":\"%x\"}\n", valid(err.Error()))
		} else {
			_, _ = fmt.Fprintf(out, "{\"ok\":\"%x\"}\n", valid(res))
		}

		if in.Buffered() == 0 {
			_ = out.Flush()
		}
	}

	_ = out.Flush()
	_ = os.RemoveAll(tempDir)
}

// tempDir is the directory for the files of the functions.
var tempDir = must(os.MkdirTemp("", "agh-os-oracle-"))

// hideDir removes the name of the directory, which is different in the port.
func hideDir(s, dir string) (res string) { return strings.ReplaceAll(s, dir, "DIR") }
