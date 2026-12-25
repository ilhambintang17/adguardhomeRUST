package main

import (
	"strconv"
	"time"

	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/validate"
)

type testValidator struct {
	err error
}

func (v testValidator) Validate() error { return v.err }

func init() {
	register(map[string]func(a args) (res string, err error){
		"validate_int": func(a args) (string, error) {
			name := a.str(0)
			v, minV, maxV := a.int(1), a.int(2), a.int(3)

			return join(
				quoteErr(validate.Equal(name, v, minV)),
				quoteErr(validate.InRange(name, v, minV, maxV)),
				quoteErr(validate.NoGreaterThan(name, v, maxV)),
				quoteErr(validate.NoLessThan(name, v, minV)),
				quoteErr(validate.NotEmpty(name, v)),
				quoteErr(validate.NotNegative(name, v)),
				quoteErr(validate.Positive(name, v)),
			), nil
		},
		"validate_float": func(a args) (string, error) {
			name := a.str(0)
			v, minV, maxV := a.float(1), a.float(2), a.float(3)

			return join(
				quoteErr(validate.Equal(name, v, minV)),
				quoteErr(validate.InRange(name, v, minV, maxV)),
				quoteErr(validate.NoGreaterThan(name, v, maxV)),
				quoteErr(validate.NoLessThan(name, v, minV)),
				quoteErr(validate.NotEmpty(name, v)),
				quoteErr(validate.NotNegative(name, v)),
				quoteErr(validate.Positive(name, v)),
			), nil
		},
		"validate_duration": func(a args) (string, error) {
			name := a.str(0)
			v := time.Duration(a.int(1))
			minV := time.Duration(a.int(2))
			maxV := time.Duration(a.int(3))

			return join(
				quoteErr(validate.Equal(name, v, minV)),
				quoteErr(validate.InRange(name, v, minV, maxV)),
				quoteErr(validate.NoGreaterThan(name, v, maxV)),
				quoteErr(validate.NoLessThan(name, v, minV)),
				quoteErr(validate.NotEmpty(name, v)),
				quoteErr(validate.NotNegative(name, v)),
				quoteErr(validate.Positive(name, v)),
			), nil
		},
		"validate_str": func(a args) (string, error) {
			name := a.str(0)
			s1, s2 := a.str(1), a.str(2)

			return join(
				quoteErr(validate.Equal(name, s1, s2)),
				quoteErr(validate.NotEmpty(name, s1)),
			), nil
		},
		"validate_misc": func(a args) (string, error) {
			name := a.str(0)
			var ptr *int
			if a.str(1) == "1" {
				v := 1
				ptr = &v
			}
			var slice []string
			switch a.str(2) {
			case "empty":
				slice = []string{}
			case "some":
				slice = []string{"x"}
			}

			var items []*testValidator
			var errs []error
			for i, msg := range a.strs(3) {
				var e error
				if msg != "" {
					e = errors.Error(msg)
				}
				v := &testValidator{err: e}
				items = append(items, v)
				errs = validate.Append(errs, name+"."+strconv.Itoa(i), v)
			}

			return join(
				quoteErr(validate.NotNil(name, ptr)),
				quoteErr(validate.NotEmptySlice(name, slice)),
				quoteErr(errors.Join(errs...)),
				quoteErr(validate.Slice(name, items)),
			), nil
		},
	})
}
