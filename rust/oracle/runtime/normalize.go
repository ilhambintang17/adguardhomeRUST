package main

import (
	"cmp"
	"maps"
	"regexp"
	"slices"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/stats"
)

// Go picks some values from the wall clock, random sources, or map iteration.
// These helpers replace them so that two runs produce the same bytes.  A port
// must apply the same rules before comparing its output.

var rfc3339Re = regexp.MustCompile(`\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(\.\d+)?(Z|[+-]\d\d:\d\d)`)

// normalizeTimes replaces every timestamp taken between start and now with
// 2000-01-01T00:00:00Z plus its chronological rank in seconds, across all
// blobs.  Timestamps outside the window are fixed inputs and stay untouched.
func normalizeTimes(start time.Time, blobs ...*[]byte) {
	start, end := start.Round(0), time.Now().Round(0)
	parse := func(b []byte) (t time.Time, ok bool) {
		t, err := time.Parse(time.RFC3339Nano, string(b))

		return t, err == nil && !t.Before(start) && !t.After(end)
	}

	var seen []int64
	for _, blob := range blobs {
		for _, m := range rfc3339Re.FindAll(*blob, -1) {
			if t, ok := parse(m); ok {
				seen = append(seen, t.UnixNano())
			}
		}
	}
	slices.Sort(seen)
	seen = slices.Compact(seen)

	epoch := time.Date(2000, 1, 1, 0, 0, 0, 0, time.UTC)
	for _, blob := range blobs {
		if *blob == nil {
			continue
		}

		*blob = rfc3339Re.ReplaceAllFunc(*blob, func(m []byte) []byte {
			t, ok := parse(m)
			if !ok {
				return m
			}

			rank, _ := slices.BinarySearch(seen, t.UnixNano())

			return []byte(epoch.Add(time.Duration(rank+1) * time.Second).Format(time.RFC3339Nano))
		})
	}
}

// sortTop orders single-entry maps by value, largest first, then by name.
func sortTop[V cmp.Ordered](top []map[string]V) {
	key := func(m map[string]V) (name string, v V) {
		for name = range maps.Keys(m) {
			v = m[name]
		}

		return name, v
	}

	slices.SortFunc(top, func(a, b map[string]V) int {
		an, av := key(a)
		bn, bv := key(b)

		return cmp.Or(cmp.Compare(bv, av), cmp.Compare(an, bn))
	})
}

// sortStatsTops fixes the order of equal entries in the top lists.  Go sorts
// them from map iteration, so their order is random.
func sortStatsTops(resp *stats.StatsResp) {
	sortTop(resp.TopQueried)
	sortTop(resp.TopClients)
	sortTop(resp.TopBlocked)
	sortTop(resp.TopUpstreamsResponses)
	sortTop(resp.TopUpstreamsAvgTime)
}
