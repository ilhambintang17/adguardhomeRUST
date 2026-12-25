// Package shapes has types that cover the parts of encoding/json that the other
// packages use in few places.
package shapes

import (
	"net/netip"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
)

type scalars struct {
	Bool    bool    `json:"bool"`
	Int     int     `json:"int"`
	Int8    int8    `json:"int8"`
	Int16   int16   `json:"int16"`
	Int32   int32   `json:"int32"`
	Int64   int64   `json:"int64"`
	Uint    uint    `json:"uint"`
	Uint8   uint8   `json:"uint8"`
	Uint16  uint16  `json:"uint16"`
	Uint32  uint32  `json:"uint32"`
	Uint64  uint64  `json:"uint64"`
	Float64 float64 `json:"float64"`
	String  string  `json:"string"`
}

type optional struct {
	Bool    bool              `json:"bool,omitempty"`
	Int     int               `json:"int,omitempty"`
	Float64 float64           `json:"float64,omitempty"`
	String  string            `json:"string,omitempty"`
	Ptr     *int              `json:"ptr,omitempty"`
	Slice   []string          `json:"slice,omitempty"`
	Map     map[string]string `json:"map,omitempty"`
	Any     any               `json:"any,omitempty"`
	Inner   inner             `json:"inner,omitempty"`
	Null    aghalg.NullBool   `json:"null,omitempty"`
	Addr    netip.Addr        `json:"addr,omitzero"`
	Time    time.Time         `json:"time,omitempty"`
}

type inner struct {
	A int      `json:"a"`
	B string   `json:"b,omitempty"`
	C *inner2  `json:"c"`
	D []string `json:"d"`
}

type inner2 struct {
	X *string `json:"x"`
	Y uint8   `json:"y"`
}

type containers struct {
	Slice     []inner            `json:"slice"`
	Slices    [][]int            `json:"slices"`
	PtrSlice  *[]inner           `json:"ptr_slice"`
	SlicePtr  []*inner           `json:"slice_ptr"`
	Map       map[string]inner   `json:"map"`
	MapSlice  map[string][]int   `json:"map_slice"`
	MapPtr    map[string]*inner2 `json:"map_ptr"`
	SliceMap  []map[string]bool  `json:"slice_map"`
	Any       any                `json:"any"`
	Anys      []any              `json:"anys"`
	MapAny    map[string]any     `json:"map_any"`
	PtrPtr    **int              `json:"ptr_ptr"`
	Anonymous struct {
		Port uint16 `json:"port"`
	} `json:"anonymous"`
}

type base struct {
	Name  string `json:"name"`
	Value int    `json:"value"`
	Upper int    `json:"UPPER"`
}

type middle struct {
	base
	Middle int `json:"middle"`
	Fold   int `json:"NAME"`
}

type other struct {
	Lower  int    `json:"upper"`
	Kelvin string `json:"kelvins"`
}

type embedding struct {
	middle
	Own int `json:"own"`
	other
	Last int `json:"last-one"`
}

type custom struct {
	Null         aghalg.NullBool       `json:"null"`
	Addr         netip.Addr            `json:"addr"`
	AddrPtr      *netip.Addr           `json:"addr_ptr"`
	AddrPort     netip.AddrPort        `json:"addr_port"`
	Prefix       netip.Prefix          `json:"prefix"`
	Addrs        []netip.Addr          `json:"addrs"`
	Theme        configmgr.Theme       `json:"theme"`
	Duration     time.Duration         `json:"duration"`
	JSONDuration aghhttp.JSONDuration  `json:"json_duration"`
	JSONTime     aghhttp.JSONTime      `json:"json_time"`
	Time         time.Time             `json:"time"`
	TimePtr      *time.Time            `json:"time_ptr"`
	Weekly       *schedule.Weekly      `json:"weekly"`
	WeeklyValue  schedule.Weekly       `json:"weekly_value"`
	AddrMap      map[string]netip.Addr `json:"addr_map"`
}

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"scalars":    func() any { return &scalars{} },
		"optional":   func() any { return &optional{} },
		"containers": func() any { return &containers{} },
		"embedding":  func() any { return &embedding{} },
		"custom":     func() any { return &custom{} },
		"any":        func() any { return new(any) },
		"int":        func() any { return new(int) },
		"string":     func() any { return new(string) },
		"addr":       func() any { return new(netip.Addr) },
		"null_bool":  func() any { return new(aghalg.NullBool) },
		"strings":    func() any { return new([]string) },
		"inners":     func() any { return new([]inner) },
		"ptr":        func() any { return new(*inner) },
		"map":        func() any { return new(map[string][]inner) },
		"weekly":     func() any { return new(schedule.Weekly) },
		"time":       func() any { return new(time.Time) },
	}
}
