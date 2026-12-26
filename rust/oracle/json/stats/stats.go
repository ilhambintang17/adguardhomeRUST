// Package stats has copies of the unexported JSON types of the package with the
// same name, since their names are a part of the error messages.
package stats

import (
	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
)

type getConfigResp struct {
	Ignored        []string        `json:"ignored"`
	Interval       float64         `json:"interval"`
	Enabled        aghalg.NullBool `json:"enabled"`
	IgnoredEnabled aghalg.NullBool `json:"ignored_enabled"`
}

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"getConfigResp": func() any { return &getConfigResp{} },
	}
}
