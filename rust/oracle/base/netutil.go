package main

import (
	"golang.org/x/net/idna"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"to_ascii": func(a args) (string, error) {
			s, err := idna.ToASCII(a.str(0))

			return s + "|" + join(err), nil
		},
		"to_unicode": func(a args) (string, error) {
			s, err := idna.ToUnicode(a.str(0))

			return s + "|" + join(err), nil
		},
	})
}
