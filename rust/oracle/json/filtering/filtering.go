// Package filtering has copies of the unexported JSON types of the package with the
// same name, since their names are a part of the error messages.
package filtering

import (
	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
)

type filterAddJSON struct {
	Name      string `json:"name"`
	URL       string `json:"url"`
	Whitelist bool   `json:"whitelist"`
}

type filterURLReqData struct {
	Name    string `json:"name"`
	URL     string `json:"url"`
	Enabled bool   `json:"enabled"`
}

type filterURLReq struct {
	Data      *filterURLReqData `json:"data"`
	URL       string            `json:"url"`
	Whitelist bool              `json:"whitelist"`
}

type filteringRulesReq struct {
	Rules []string `json:"rules"`
}

type filterJSON struct {
	URL         string         `json:"url"`
	Name        string         `json:"name"`
	LastUpdated string         `json:"last_updated,omitempty"`
	ID          rulelist.APIID `json:"id"`
	RulesCount  uint64         `json:"rules_count"`
	Enabled     bool           `json:"enabled"`
}

type filteringConfig struct {
	Filters          []filterJSON `json:"filters"`
	WhitelistFilters []filterJSON `json:"whitelist_filters"`
	UserRules        []string     `json:"user_rules"`
	Interval         uint32       `json:"interval"` // in hours
	Enabled          bool         `json:"enabled"`
}

type rewriteEntryJSON struct {
	Domain  string          `json:"domain"`
	Answer  string          `json:"answer"`
	Enabled aghalg.NullBool `json:"enabled"`
}

type rewriteUpdateJSON struct {
	Target rewriteEntryJSON `json:"target"`
	Update rewriteEntryJSON `json:"update"`
}

type rewriteSettings struct {
	Enabled bool `json:"enabled"`
}

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"filterAddJSON":     func() any { return &filterAddJSON{} },
		"filterURLReq":      func() any { return &filterURLReq{} },
		"filteringRulesReq": func() any { return &filteringRulesReq{} },
		"filteringConfig":   func() any { return &filteringConfig{} },
		"rewriteEntryJSON":  func() any { return &rewriteEntryJSON{} },
		"rewriteUpdateJSON": func() any { return &rewriteUpdateJSON{} },
		"rewriteSettings":   func() any { return &rewriteSettings{} },
		"SafeSearchConfig":  func() any { return &filtering.SafeSearchConfig{} },
		"BlockedServices":   func() any { return &filtering.BlockedServices{} },
		"request": func() any {
			type request struct {
				URL       string `json:"url"`
				Whitelist bool   `json:"whitelist"`
			}

			return &request{}
		},
		"Req": func() any {
			type Req struct {
				White bool `json:"whitelist"`
			}

			return &Req{}
		},
		"settings": func() any {
			return &struct {
				Enabled aghalg.NullBool `json:"enabled"`
			}{}
		},
	}
}
