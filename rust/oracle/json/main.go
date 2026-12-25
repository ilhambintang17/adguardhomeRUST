// Command json answers requests about encoding/json with the types of AdGuard
// Home.  Every line of the input is a request, and every line of the output is
// the answer to it.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"math"
	"os"
	"strings"
	"time"

	"github.com/AdguardTeam/golibs/errors"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/dhcpd"
	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/dnsforward"
	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/filtering"
	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/home"
	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/querylog"
	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/shapes"
	"github.com/AdguardTeam/AdGuardHome/rust/oracle/json/stats"
)

// request is a request to the oracle.
type request struct {
	// Op is one of "stream", "unmarshal", "string", "float64", and "time".
	Op string `json:"op"`

	// Shape is the name of the type to decode into.
	Shape string `json:"shape"`

	// Calls are the calls to the decoder: "d" decodes into the last value, "n"
	// decodes into a new value, and "t" reads a token.
	Calls string `json:"calls"`

	// Data is the input.
	Data []byte `json:"data"`

	// Reads are the lengths of the reads, repeated until the end of the data.
	Reads []int `json:"reads"`

	// Fail makes the reader return an error after the data.
	Fail bool `json:"fail"`

	// Bits are the bits of the floating-point number.
	Bits uint64 `json:"bits"`

	// Unix, Nanos, and Offset make a time.
	Unix   int64 `json:"unix"`
	Nanos  int64 `json:"nanos"`
	Offset int   `json:"offset"`
}

// constructors are the types by their names.
var constructors = map[string]func() any{}

func main() {
	for pkg, s := range map[string]map[string]func() any{
		"dhcpd":      dhcpd.Shapes(),
		"dnsforward": dnsforward.Shapes(),
		"filtering":  filtering.Shapes(),
		"home":       home.Shapes(),
		"querylog":   querylog.Shapes(),
		"shapes":     shapes.Shapes(),
		"stats":      stats.Shapes(),
	} {
		for name, f := range maps.All(s) {
			constructors[pkg+"."+name] = f
		}
	}

	in := bufio.NewReaderSize(os.Stdin, 1<<16)
	out := bufio.NewWriterSize(os.Stdout, 1<<16)
	for {
		line, err := in.ReadBytes('\n')
		if err == io.EOF {
			break
		} else if err != nil {
			panic(err)
		}

		req := &request{}
		err = json.Unmarshal(line, req)
		if err != nil {
			panic(fmt.Errorf("bad request %q: %w", line, err))
		}

		_, _ = out.Write(answer(req))
		_ = out.WriteByte('\n')
		if in.Buffered() == 0 {
			_ = out.Flush()
		}
	}

	_ = out.Flush()
}

// answer returns the answer to the request.
func answer(req *request) (line []byte) {
	switch req.Op {
	case "stream":
		return stream(req)
	case "unmarshal":
		v := newValue(req.Shape)

		return encoded(v, json.Unmarshal(req.Data, v))
	case "string":
		return marshaled(json.Marshal(string(req.Data)))
	case "float64":
		return marshaled(json.Marshal(math.Float64frombits(req.Bits)))
	case "time":
		t := time.Unix(req.Unix, req.Nanos).In(time.FixedZone("", req.Offset))

		return marshaled(json.Marshal(&t))
	default:
		panic(fmt.Errorf("bad op %q", req.Op))
	}
}

// newValue returns a pointer to a new value.
func newValue(shape string) (v any) {
	f, ok := constructors[shape]
	if !ok {
		panic(fmt.Errorf("bad shape %q", shape))
	}

	return f()
}

// marshaled returns the answer with an encoded value.
func marshaled(b []byte, err error) (line []byte) {
	if err != nil {
		b, _ = json.Marshal(err.Error())

		return fmt.Appendf(nil, `{"err":%s}`, b)
	}

	return fmt.Appendf(nil, `{"ok":%s}`, b)
}

// encoded returns the answer with the result of decoding.  The value is there
// even when there is an error, since the callers can see it.
func encoded(v any, decodeErr error) (line []byte) {
	msg := "null"
	if decodeErr != nil {
		b, _ := json.Marshal(decodeErr.Error())
		msg = string(b)
	}

	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetIndent("", "  ")
	encErr := enc.Encode(v)

	b, err := json.Marshal(v)
	if (err == nil) != (encErr == nil) {
		panic(fmt.Errorf("encoder: %v; marshal: %w", encErr, err))
	}
	res := marshaled(b, err)

	if err == nil {
		indented, _ := json.Marshal(buf.String())

		return fmt.Appendf(nil, `{"ok":[%s,%s,%s]}`, msg, res, indented)
	}

	return fmt.Appendf(nil, `{"ok":[%s,%s]}`, msg, res)
}

// stream makes calls to a decoder.
func stream(req *request) (line []byte) {
	dec := json.NewDecoder(&reader{data: req.Data, reads: req.Reads, fail: req.Fail})
	if strings.ContainsRune(req.Calls, 't') {
		// The query log uses this option for tokens.
		dec.UseNumber()
	}

	var v any
	line = append(line, `{"ok":[`...)
	for i, call := range req.Calls {
		if i > 0 {
			line = append(line, ',')
		}

		switch call {
		case 'n':
			v = newValue(req.Shape)
			line = append(line, encoded(v, dec.Decode(v))...)
		case 'd':
			line = append(line, encoded(v, dec.Decode(v))...)
		case 't':
			line = append(line, token(dec.Token())...)
		}
	}

	return append(line, "]}"...)
}

// token returns the answer with a token.
func token(tok json.Token, err error) (line []byte) {
	switch v := tok.(type) {
	case json.Delim:
		return marshaled(json.Marshal([]any{"delim", v.String()}))
	case json.Number:
		return marshaled(json.Marshal([]any{"number", string(v)}))
	default:
		return marshaled(json.Marshal([]any{v}))
	case nil:
		if err != nil {
			return marshaled(nil, err)
		}

		return marshaled(json.Marshal([]any{nil}))
	}
}

// reader returns the data in parts.
type reader struct {
	data  []byte
	reads []int
	next  int
	fail  bool
}

// type check
var _ io.Reader = (*reader)(nil)

// Read implements the [io.Reader] interface for *reader.
func (r *reader) Read(b []byte) (n int, err error) {
	if len(r.data) == 0 {
		if r.fail {
			return 0, errors.Error("read failure")
		}

		return 0, io.EOF
	}

	n = len(b)
	if len(r.reads) > 0 {
		n = r.reads[r.next%len(r.reads)]
		r.next++
	}

	n = copy(b[:min(n, len(b))], r.data)
	r.data = r.data[n:]

	return n, nil
}
