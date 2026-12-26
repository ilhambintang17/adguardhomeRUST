package main

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/AdguardTeam/golibs/container"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"container_mapset": func(a args) (string, error) {
			set := container.NewMapSet[string]()
			var out []string
			for _, cmd := range a.strs(0) {
				op, arg, _ := strings.Cut(cmd, ":")
				switch op {
				case "add":
					set.Add(arg)
				case "del":
					set.Delete(arg)
				case "has":
					out = append(out, strconv.FormatBool(set.Has(arg)))
				case "clr":
					set.Clear()
				case "len":
					out = append(out, strconv.Itoa(set.Len()))
				case "eq":
					other := container.NewMapSet(strings.Split(arg, ",")...)
					if arg == "" {
						other = container.NewMapSet[string]()
					}
					out = append(out, strconv.FormatBool(set.Equal(other)))
				case "clone_add":
					cl := set.Clone()
					cl.Add(arg)
					out = append(out, container.MapSetToString(cl))
				case "intersect":
					other := container.NewMapSet(strings.Split(arg, ",")...)
					if arg == "" {
						other = container.NewMapSet[string]()
					}
					set = set.Intersection(set, other)
				case "intersects":
					other := container.NewMapSet(strings.Split(arg, ",")...)
					if arg == "" {
						other = container.NewMapSet[string]()
					}
					out = append(out, strconv.FormatBool(set.Intersects(other)))
				case "vals":
					vals := set.Values()
					slices.Sort(vals)
					out = append(out, fmt.Sprintf("%q", vals))
				case "range":
					limit, _ := strconv.Atoi(arg)
					var got []string
					set.Range(func(v string) bool {
						got = append(got, v)
						return len(got) < limit
					})
					out = append(out, strconv.Itoa(len(got)))
				case "str":
					out = append(out, container.MapSetToString(set))
				}
			}
			out = append(out, container.MapSetToString(set))

			return strings.Join(out, "|"), nil
		},
		"container_sorted_slice_set": func(a args) (string, error) {
			initVals := []string{}
			if a.str(0) != "" {
				initVals = strings.Split(a.str(0), ",")
			}
			set := container.NewSortedSliceSet(initVals...)
			var out []string
			for _, cmd := range a.strs(1) {
				op, arg, _ := strings.Cut(cmd, ":")
				switch op {
				case "add":
					set.Add(arg)
				case "del":
					set.Delete(arg)
				case "has":
					out = append(out, strconv.FormatBool(set.Has(arg)))
				case "clr":
					set.Clear()
				case "len":
					out = append(out, strconv.Itoa(set.Len()))
				case "eq":
					other := container.NewSortedSliceSet[string]()
					if arg != "" {
						other = container.NewSortedSliceSet(strings.Split(arg, ",")...)
					}
					out = append(out, strconv.FormatBool(set.Equal(other)))
				case "clone_add":
					cl := set.Clone()
					cl.Add(arg)
					out = append(out, cl.String())
				case "intersects":
					other := container.NewSortedSliceSet[string]()
					if arg != "" {
						other = container.NewSortedSliceSet(strings.Split(arg, ",")...)
					}
					out = append(out, strconv.FormatBool(set.Intersects(other)))
				case "vals":
					out = append(out, fmt.Sprintf("%q", set.Values()))
				case "range":
					limit, _ := strconv.Atoi(arg)
					var got []string
					set.Range(func(v string) bool {
						if len(got) >= limit {
							return false
						}
						got = append(got, v)
						return true
					})
					out = append(out, fmt.Sprintf("%q", got))
				}
			}
			out = append(out, set.String())

			return strings.Join(out, "|"), nil
		},
		"container_ring_buffer": func(a args) (string, error) {
			size := uint(a.uint(0))
			rb := container.NewRingBuffer[int64](size)
			var out []string
			for _, cmd := range a.strs(1) {
				op, arg, _ := strings.Cut(cmd, ":")
				switch op {
				case "push":
					n, _ := strconv.ParseInt(arg, 10, 64)
					rb.Push(n)
				case "clr":
					rb.Clear()
				case "len":
					out = append(out, strconv.FormatUint(uint64(rb.Len()), 10))
				case "range":
					limit, _ := strconv.Atoi(arg)
					var got []int64
					rb.Range(func(v int64) bool {
						if len(got) >= limit {
							return false
						}
						got = append(got, v)
						return true
					})
					out = append(out, fmt.Sprintf("%v", got))
				case "rev":
					limit, _ := strconv.Atoi(arg)
					var got []int64
					rb.ReverseRange(func(v int64) bool {
						if len(got) >= limit {
							return false
						}
						got = append(got, v)
						return true
					})
					out = append(out, fmt.Sprintf("%v", got))
				}
			}

			return strings.Join(out, "|"), nil
		},
	})
}
