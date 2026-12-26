// Command schedule answers requests about internal/aghalg,
// internal/schedule, and time.Location.  Every line of input is a JSON request,
// and every line of output is {"ok":...} or {"err":...}.
package main

import (
	"archive/zip"
	"bufio"
	"cmp"
	"encoding/json"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
)

type unixTime struct {
	Sec  int64 `json:"sec"`
	Nsec int64 `json:"nsec"`
}

type mapOp struct {
	Op  string `json:"op"`
	Key string `json:"key"`
	Val int64  `json:"val"`
}

type request struct {
	Op       string          `json:"op"`
	Name     string          `json:"name"`
	Unix     []int64         `json:"unix"`
	Times    []unixTime      `json:"times"`
	Config   json.RawMessage `json:"config"`
	Data     []byte          `json:"data"`
	Bool     bool            `json:"bool"`
	StrLists [][]string      `json:"str_lists"`
	IntLists [][]int64       `json:"int_lists"`
	Slices   [][]string      `json:"slices"`
	MapOps   []mapOp         `json:"map_ops"`
	Reverse  bool            `json:"reverse"`
}

type locPoint struct {
	Offset  int `json:"offset"`
	Year    int `json:"year"`
	Month   int `json:"month"`
	Day     int `json:"day"`
	Hour    int `json:"hour"`
	Minute  int `json:"minute"`
	Second  int `json:"second"`
	Weekday int `json:"weekday"`
}

func main() {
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
		if err = json.Unmarshal(line, req); err != nil {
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

func answer(req *request) []byte {
	res, err := handle(req)
	if err != nil {
		b, _ := json.Marshal(err.Error())

		return fmt.Appendf(nil, `{"err":%s}`, b)
	}

	b, err := json.Marshal(res)
	if err != nil {
		panic(err)
	}

	return fmt.Appendf(nil, `{"ok":%s}`, b)
}

func handle(req *request) (any, error) {
	switch req.Op {
	case "load_location":
		loc, err := time.LoadLocation(req.Name)
		if err != nil {
			return nil, err
		}

		return locResponse(loc, req.Unix), nil
	case "tzdata":
		return []byte(tzdata()), nil
	case "tzdata_names":
		names := []string{}
		for _, f := range tzdataZip().File {
			names = append(names, f.Name)
		}

		return names, nil
	case "load_embedded":
		data, err := fs.ReadFile(tzdataZip(), req.Name)
		if err != nil {
			return nil, err
		}
		loc, err := time.LoadLocationFromTZData(req.Name, data)
		if err != nil {
			return nil, err
		}

		return locResponse(loc, req.Unix), nil
	case "errno":
		return syscall.Errno(req.Unix[0]).Error(), nil
	case "local":
		return locResponse(time.Local, req.Unix), nil
	case "weekly_config":
		w := &schedule.Weekly{}
		if err := json.Unmarshal(req.Config, w); err != nil {
			return nil, err
		}

		return weeklyResponse(w, req.Times)
	case "weekly_empty":
		return weeklyResponse(schedule.EmptyWeekly(), req.Times)
	case "weekly_full":
		return weeklyResponse(schedule.FullWeekly(), req.Times)
	case "null_bool":
		var nb aghalg.NullBool
		if err := nb.UnmarshalJSON(req.Data); err != nil {
			return nil, err
		}
		b, err := json.Marshal(nb)
		if err != nil {
			return nil, err
		}

		return map[string]string{
			"str":  nb.String(),
			"json": string(b),
		}, nil
	case "bool_to_null_bool":
		return aghalg.BoolToNullBool(req.Bool).String(), nil
	case "uniq_str":
		return runUniq(req.StrLists)
	case "uniq_int":
		return runUniq(req.IntLists)
	case "coalesce_slice":
		return aghalg.CoalesceSlice(req.Slices...), nil
	case "sorted_map":
		return runSortedMap(req.MapOps, req.Reverse), nil
	default:
		panic(fmt.Errorf("bad op %q", req.Op))
	}
}

// tzdata returns the database that package time/tzdata puts into a program.
var tzdata = sync.OnceValue(func() string {
	path := filepath.Join(build.Default.GOROOT, "src/time/tzdata/zzipdata.go")
	file, err := parser.ParseFile(token.NewFileSet(), path, nil, 0)
	if err != nil {
		panic(err)
	}

	spec := file.Decls[0].(*ast.GenDecl).Specs[0].(*ast.ValueSpec)
	var data strings.Builder
	ast.Inspect(spec.Values[0], func(n ast.Node) bool {
		if lit, ok := n.(*ast.BasicLit); ok {
			part, err := strconv.Unquote(lit.Value)
			if err != nil {
				panic(err)
			}
			data.WriteString(part)
		}

		return true
	})

	return data.String()
})

var tzdataZip = sync.OnceValue(func() *zip.Reader {
	r, err := zip.NewReader(strings.NewReader(tzdata()), int64(len(tzdata())))
	if err != nil {
		panic(err)
	}

	return r
})

func locResponse(loc *time.Location, unix []int64) any {
	points := make([]locPoint, 0, len(unix))
	for _, sec := range unix {
		t := time.Unix(sec, 0).In(loc)
		_, offset := t.Zone()
		points = append(points, locPoint{
			Offset:  offset,
			Year:    t.Year(),
			Month:   int(t.Month()),
			Day:     t.Day(),
			Hour:    t.Hour(),
			Minute:  t.Minute(),
			Second:  t.Second(),
			Weekday: int(t.Weekday()),
		})
	}

	return map[string]any{
		"name":   loc.String(),
		"points": points,
	}
}

func weeklyResponse(w *schedule.Weekly, times []unixTime) (any, error) {
	results := make([]bool, 0, len(times))
	for _, ts := range times {
		results = append(results, w.Contains(time.Unix(ts.Sec, ts.Nsec)))
	}
	b, err := json.Marshal(w)
	if err != nil {
		return nil, err
	}

	return map[string]any{
		"results": results,
		"json":    string(b),
	}, nil
}

func runUniq[T cmp.Ordered](lists [][]T) (any, error) {
	uc := aghalg.UniqChecker[T]{}
	for i, list := range lists {
		if i == 0 {
			uc.Add(list...)
		} else {
			other := aghalg.UniqChecker[T]{}
			other.Add(list...)
			uc = uc.Merge(other)
		}
	}

	return nil, uc.Validate()
}

func runSortedMap(ops []mapOp, reverse bool) []any {
	var m *aghalg.SortedMap[string, int64]
	if reverse {
		m = aghalg.NewSortedMapFunc[string, int64](func(a, b string) int {
			return strings.Compare(b, a)
		})
	} else {
		m = aghalg.NewSortedMap[string, int64]()
	}

	out := make([]any, 0, len(ops))
	for _, op := range ops {
		switch op.Op {
		case "set":
			m.Set(op.Key, op.Val)
		case "get":
			v, ok := m.Get(op.Key)
			out = append(out, []any{ok, v})
		case "del":
			m.Del(op.Key)
		case "clear":
			m.Clear()
		case "range":
			var entries [][]any
			m.Range(func(k string, v int64) bool {
				entries = append(entries, []any{k, v})
				return true
			})
			out = append(out, entries)
		default:
			panic(fmt.Errorf("bad map op %q", op.Op))
		}
	}

	return out
}
