package main

import (
	"bytes"
	"encoding/gob"
	"encoding/hex"
	"fmt"
	"strconv"
	"strings"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/bbolt/stats"
)

// canon writes u as text that the Rust tests write the same way.
func canon(u *stats.Unit) (s string) {
	sb := &strings.Builder{}
	sb.WriteString("N:")
	for _, n := range u.NResult {
		fmt.Fprintf(sb, "%d,", n)
	}

	for _, ps := range [][]stats.Pair{
		u.Domains,
		u.BlockedDomains,
		u.Clients,
		u.UpstreamsResponses,
		u.UpstreamsTimeSum,
	} {
		sb.WriteString(";")
		for _, p := range ps {
			fmt.Fprintf(sb, "%x=%d,", p.Name, p.Count)
		}
	}

	fmt.Fprintf(sb, ";%d;%d", u.NTotal, u.TimeAvg)

	return sb.String()
}

func num(s string) (n uint64) { return must(strconv.ParseUint(s, 10, 64)) }

// parse is the reverse of canon.
func parse(s string) (u *stats.Unit) {
	f := strings.Split(s, ";")
	u = &stats.Unit{NTotal: num(f[6]), TimeAvg: uint32(num(f[7]))}
	for _, n := range list(f[0][2:]) {
		u.NResult = append(u.NResult, num(n))
	}

	for i, dst := range []*[]stats.Pair{
		&u.Domains,
		&u.BlockedDomains,
		&u.Clients,
		&u.UpstreamsResponses,
		&u.UpstreamsTimeSum,
	} {
		for _, it := range list(f[i+1]) {
			name, count, _ := strings.Cut(it, "=")
			*dst = append(*dst, stats.Pair{
				Name:  string(must(hex.DecodeString(name))),
				Count: num(count),
			})
		}
	}

	return u
}

func list(s string) (l []string) {
	if s == "" {
		return nil
	}

	return strings.Split(strings.TrimSuffix(s, ","), ",")
}

func gobEncode(a []string) (res []byte, err error) {
	buf := &bytes.Buffer{}
	err = gob.NewEncoder(buf).Encode(parse(string(unhex(a[0]))))

	return buf.Bytes(), err
}

func gobDecode(a []string) (res []byte, err error) {
	u := &stats.Unit{}
	err = gob.NewDecoder(bytes.NewReader(unhex(a[0]))).Decode(u)
	if err != nil {
		return nil, err
	}

	return []byte(canon(u)), nil
}

// Types whose streams have something to skip or to reject.
type (
	inner struct {
		Name  string
		Count uint64
		Extra []string
		Sub   *inner
	}

	arr [3]int

	other struct {
		Domains []inner
		Ignored map[string]arr
		Any     any
		F       float64
		C       complex128
		B       []byte
		Ok      bool
		NTotal  uint64
		NResult []uint64
		TimeAvg uint32
		Clients []inner
		Nested  [][]inner
	}

	wrong struct {
		NTotal  int
		TimeAvg uint32
	}

	small struct {
		NTotal  uint32
		TimeAvg uint64
	}

	nothing struct {
		A, B int
	}
)

// gobSamples returns streams that other Go types give.
func gobSamples(_ []string) (res []byte, err error) {
	gob.Register(inner{})

	in := inner{Name: "a", Count: 3, Extra: []string{"x", ""}, Sub: &inner{Name: "b"}}
	sb := &strings.Builder{}
	for _, v := range []any{
		other{
			Domains: []inner{in, {}},
			Ignored: map[string]arr{"k": {1, -2, 3}},
			Any:     in,
			F:       1.5,
			C:       2 + 3i,
			B:       []byte("bytes"),
			Ok:      true,
			NTotal:  7,
			NResult: []uint64{1, 2},
			TimeAvg: 9,
			Clients: []inner{in},
			Nested:  [][]inner{{in}, {}},
		},
		other{},
		wrong{NTotal: -1, TimeAvg: 2},
		small{NTotal: 5, TimeAvg: 1 << 40},
		small{NTotal: 5, TimeAvg: 4},
		nothing{A: 1},
		struct{}{},
		[]stats.Pair{{Name: "x", Count: 1}},
		42,
		"text",
		map[string]int{"a": 1},
	} {
		buf := &bytes.Buffer{}
		if err = gob.NewEncoder(buf).Encode(v); err != nil {
			return nil, err
		}

		fmt.Fprintf(sb, "%x\n", buf.Bytes())
	}

	return []byte(sb.String()), nil
}
