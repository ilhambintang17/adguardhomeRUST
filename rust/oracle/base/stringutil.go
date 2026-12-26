package main

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/AdguardTeam/golibs/stringutil"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"stringutil_contains_fold": func(a args) (string, error) {
			return join(stringutil.ContainsFold(a.str(0), a.str(1))), nil
		},
		"stringutil_split_trimmed": func(a args) (string, error) {
			res := stringutil.SplitTrimmed(a.str(0), a.str(1))

			return fmt.Sprintf("%q", res), nil
		},
		"stringutil_filter_out": func(a args) (string, error) {
			items := a.strs(0)
			filtered := stringutil.FilterOut(items, func(s string) bool {
				return s == "" || strings.HasPrefix(s, "#")
			})

			return fmt.Sprintf("%q", filtered), nil
		},
		"stringutil_clone_slice_or_empty": func(a args) (string, error) {
			var items []string
			if len(a) > 0 && a.str(0) != "__nil__" {
				items = a.strs(0)
			}
			cloned := stringutil.CloneSliceOrEmpty(items)

			return join(cloned == nil, fmt.Sprintf("%q", cloned)), nil
		},
		"stringutil_write_to_builder": func(a args) (string, error) {
			b := &strings.Builder{}
			stringutil.WriteToBuilder(b, a.strs(0)...)

			return strconv.Quote(b.String()), nil
		},
	})
}
