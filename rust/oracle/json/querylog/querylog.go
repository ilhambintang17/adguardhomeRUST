// Package querylog has copies of the unexported JSON types of the package with the
// same name, since their names are a part of the error messages.
package querylog

import (
	"net"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghalg"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
)

type getConfigResp struct {
	Ignored           []string        `json:"ignored"`
	Interval          float64         `json:"interval"`
	Enabled           aghalg.NullBool `json:"enabled"`
	IgnoredEnabled    aghalg.NullBool `json:"ignored_enabled"`
	AnonymizeClientIP aghalg.NullBool `json:"anonymize_client_ip"`
}

type logEntry struct {
	Time              time.Time   `json:"T"`
	QHost             string      `json:"QH"`
	QType             string      `json:"QT"`
	QClass            string      `json:"QC"`
	ReqECS            string      `json:"ECS,omitempty"`
	ClientID          string      `json:"CID,omitempty"`
	ClientProto       ClientProto `json:"CP"`
	Upstream          string      `json:",omitempty"`
	Answer            []byte      `json:",omitempty"`
	OrigAnswer        []byte      `json:",omitempty"`
	IP                net.IP      `json:"IP"`
	Result            filtering.Result
	Elapsed           time.Duration
	Cached            bool `json:",omitempty"`
	AuthenticatedData bool `json:"AD,omitempty"`
}

type ClientProto string

// Shapes returns constructors of all types.
func Shapes() map[string]func() any {
	return map[string]func() any{
		"getConfigResp": func() any { return &getConfigResp{} },
		"logEntry":      func() any { return &logEntry{} },
	}
}
