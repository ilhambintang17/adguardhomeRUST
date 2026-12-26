// Package stats holds copies of the types in internal/stats.  The package name
// is part of the gob stream.
package stats

type countPair struct {
	Name  string
	Count uint64
}

type unitDB struct {
	NResult            []uint64
	Domains            []countPair
	BlockedDomains     []countPair
	Clients            []countPair
	UpstreamsResponses []countPair
	UpstreamsTimeSum   []countPair
	NTotal             uint64
	TimeAvg            uint32
}

// Pair and Unit give the oracle access to the types without renaming them.
type (
	Pair = countPair
	Unit = unitDB
)
