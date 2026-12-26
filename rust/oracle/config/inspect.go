package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/aghuser"
	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	yaml "go.yaml.in/yaml/v4"
)

var tlsInit sync.Once

func initTLS(ctx context.Context) {
	tlsInit.Do(func() { aghtls.Init(ctx, slog.New(slog.DiscardHandler)) })
}

func inspect(req request) (res answer[any]) {
	v, err := inspectValue(req)
	if err != nil {
		return answer[any]{Err: err.Error()}
	}

	return answer[any]{OK: &v}
}

func inspectValue(req request) (v any, err error) {
	switch req.Op {
	case "addr_port":
		addr, err := aghnet.ParseAddrPort(string(req.Body), req.DefaultPort)

		return addr.String(), err
	case "subnet":
		subnet, err := aghnet.ParseSubnet(string(req.Body))

		return subnet.String(), err
	case "ignore":
		engine, err := aghnet.NewIgnoreEngine(req.Values, req.Enabled)
		if err != nil {
			return nil, err
		}
		matched := make([]bool, len(req.Hosts))
		for i, host := range req.Hosts {
			matched[i] = engine.Has(host)
		}

		return matched, nil
	case "ciphers":
		return aghtls.ParseCiphers(req.Values)
	case "login":
		return aghuser.NewLogin(string(req.Body))
	case "validate":
		err = validateSection(req)

		return true, err
	default:
		return nil, fmt.Errorf("unknown operation %q", req.Op)
	}
}

func decodeConfig[T interface{ Validate() error }](body []byte) (err error) {
	var cfg T
	if err = yaml.Unmarshal(body, &cfg); err != nil {
		return err
	}

	return cfg.Validate()
}

func validateSection(req request) (err error) {
	switch req.Section {
	case "configmgr":
		return decodeConfig[*configmgr.Config](req.Body)
	case "clients":
		return decodeConfig[*configmgr.ClientsConfig](req.Body)
	case "dhcp":
		return decodeConfig[*configmgr.DHCPConfig](req.Body)
	case "dns":
		return decodeConfig[*configmgr.DNSConfig](req.Body)
	case "filtering":
		return decodeConfig[*configmgr.FilteringConfig](req.Body)
	case "filter":
		return decodeConfig[*configmgr.Filter](req.Body)
	case "http":
		return decodeConfig[*configmgr.HTTPConfig](req.Body)
	case "log":
		return decodeConfig[*configmgr.LogConfig](req.Body)
	case "os":
		return decodeConfig[*configmgr.OSConfig](req.Body)
	case "querylog":
		return decodeConfig[*configmgr.QueryLogConfig](req.Body)
	case "statistics":
		return decodeConfig[*configmgr.StatsConfig](req.Body)
	case "tls":
		return decodeConfig[*configmgr.TLSConfig](req.Body)
	case "users":
		return decodeConfig[configmgr.WebUsers](req.Body)
	default:
		return fmt.Errorf("unknown config section %q", req.Section)
	}
}
