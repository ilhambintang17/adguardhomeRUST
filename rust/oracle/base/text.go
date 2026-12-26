package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/AdguardTeam/golibs/timeutil"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"quote":       func(a args) (string, error) { return fmt.Sprintf("%q", a.str(0)), nil },
		"quote_slice": func(a args) (string, error) { return fmt.Sprintf("%q", a.strs(0)), nil },
		"quote_rune": func(a args) (string, error) {
			r, _ := utf8.DecodeRune(a[0])

			return fmt.Sprintf("%q", r), nil
		},
		"runes": func(a args) (string, error) { return string([]rune(a.str(0))), nil },

		"parse_uint": func(a args) (string, error) {
			n, err := strconv.ParseUint(a.str(0), a.int(1), a.int(2))

			return join(n), err
		},
		"parse_int": func(a args) (string, error) {
			n, err := strconv.ParseInt(a.str(0), a.int(1), a.int(2))

			return join(n), err
		},
		"atoi": func(a args) (string, error) {
			n, err := strconv.Atoi(a.str(0))

			return join(n), err
		},
		"parse_bool": func(a args) (string, error) {
			b, err := strconv.ParseBool(a.str(0))

			return join(b), err
		},
		"parse_float": func(a args) (string, error) {
			f, err := strconv.ParseFloat(a.str(0), a.int(1))
			if math.IsNaN(f) {
				return "NaN", err
			}

			return join(math.Float64bits(f)), err
		},
		"format_float": func(a args) (string, error) {
			f := a.float(0)

			return join(
				strconv.FormatFloat(f, 'f', -1, 64),
				strconv.FormatFloat(f, 'f', a.int(1), 64),
				fmt.Sprintf("%v", f),
			), nil
		},

		"duration": func(a args) (string, error) {
			d, err := time.ParseDuration(a.str(0))

			return join(int64(d)), err
		},
		"duration_string": func(a args) (string, error) {
			d := time.Duration(a.int(0))

			return join(
				d,
				timeutil.Duration(d),
				math.Float64bits(d.Seconds()),
				math.Float64bits(d.Minutes()),
				math.Float64bits(d.Hours()),
				d.Milliseconds(),
				d.Microseconds(),
				int64(d.Truncate(time.Minute)),
			), nil
		},
		"day_duration": func(a args) (string, error) {
			var d timeutil.Duration
			err := d.UnmarshalText(a[0])

			return join(int64(d)), err
		},

		"to_lower": func(a args) (string, error) { return strings.ToLower(a.str(0)), nil },
		"to_upper": func(a args) (string, error) { return strings.ToUpper(a.str(0)), nil },
		"equal_fold": func(a args) (string, error) {
			return join(strings.EqualFold(a.str(0), a.str(1))), nil
		},
		// The properties of all runes in a range.
		"rune_table": func(a args) (string, error) {
			sb := &strings.Builder{}
			for r := rune(a.int(0)); r < rune(a.int(1)); r++ {
				if utf8.ValidRune(r) {
					_, _ = fmt.Fprintf(
						sb,
						"%x %x %x %x %t\n",
						r,
						unicode.ToLower(r),
						unicode.ToUpper(r),
						unicode.SimpleFold(r),
						strconv.IsPrint(r),
					)
				}
			}

			return sb.String(), nil
		},
	})
}
