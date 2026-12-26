package main

import (
	"github.com/AdguardTeam/golibs/mathutil"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"mathutil_bool_to_number": func(a args) (string, error) {
			cond := a.str(0) == "1"

			return join(
				mathutil.BoolToNumber[int64](cond),
				mathutil.BoolToNumber[uint64](cond),
				mathutil.BoolToNumber[float64](cond),
			), nil
		},
	})
}
