package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing/iotest"

	"github.com/AdguardTeam/golibs/hostsfile"
)

type namedBytesReader struct {
	name string
	r    *bytes.Reader
}

func (n *namedBytesReader) Read(p []byte) (int, error) { return n.r.Read(p) }
func (n *namedBytesReader) Name() string               { return n.name }

type sliceSet []hostsfile.Record

func (s *sliceSet) Add(_ context.Context, r *hostsfile.Record) {
	*s = append(*s, *r)
}

func formatRecord(r *hostsfile.Record) string {
	return fmt.Sprintf("(%s;%s;%q)", r.Addr, strconv.Quote(r.Source), r.Names)
}

func init() {
	register(map[string]func(a args) (res string, err error){
		"hostsfile_record_unmarshal": func(a args) (string, error) {
			rec := &hostsfile.Record{}
			err := rec.UnmarshalText(a[0])
			marshaled, merr := rec.MarshalText()
			if merr != nil {
				return "", merr
			}

			return join(
				quoteErr(err),
				rec.Addr,
				fmt.Sprintf("%q", rec.Names),
				strconv.Quote(string(marshaled)),
			), nil
		},
		"hostsfile_parse": func(a args) (string, error) {
			srcName := a.str(0)
			mode := a.str(1)
			data := a[2]

			var r io.Reader = bytes.NewReader(data)
			if mode == "fail" {
				r = io.MultiReader(bytes.NewReader(data), iotest.ErrReader(errors.New("reading error")))
			} else if srcName != "" {
				r = &namedBytesReader{name: srcName, r: bytes.NewReader(data)}
			}

			ctx := context.Background()
			if mode == "storage" {
				strg, err := hostsfile.NewDefaultStorage(ctx, &hostsfile.DefaultStorageConfig{
					Readers: []io.Reader{r},
				})
				if err != nil {
					return "", err
				}

				var byAddrParts []string
				addrMap := map[netip.Addr][]string{}
				strg.RangeNames(func(addr netip.Addr, names []string) bool {
					addrMap[addr] = names
					return true
				})
				for _, addr := range slices.SortedStableFunc(maps.Keys(addrMap), netip.Addr.Compare) {
					byAddrParts = append(byAddrParts, fmt.Sprintf("%s=%q", addr, addrMap[addr]))
				}

				var byNameParts []string
				nameMap := map[string][]netip.Addr{}
				strg.RangeAddrs(func(host string, addrs []netip.Addr) bool {
					nameMap[host] = addrs
					return true
				})
				for _, host := range slices.Sorted(maps.Keys(nameMap)) {
					byNameParts = append(byNameParts, fmt.Sprintf("%s=%v", strconv.Quote(host), nameMap[host]))
				}

				return join(
					strings.Join(byAddrParts, ","),
					strings.Join(byNameParts, ","),
				), nil
			}

			var recs sliceSet
			err := hostsfile.Parse(ctx, &recs, r, nil)
			var recStrs []string
			for i := range recs {
				recStrs = append(recStrs, formatRecord(&recs[i]))
			}

			return join(quoteErr(err), strings.Join(recStrs, ",")), nil
		},
		"hostsfile_default_paths": func(a args) (string, error) {
			paths, err := hostsfile.DefaultHostsPaths()
			if err != nil {
				return "", err
			}

			return fmt.Sprintf("%q", paths), nil
		},
	})
}
