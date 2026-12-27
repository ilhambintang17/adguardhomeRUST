package main

import (
	"context"
	"fmt"
	"log/slog"
	"sync"
	"testing/fstest"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghtls"
	"github.com/AdguardTeam/AdGuardHome/internal/aghuser"
	"github.com/AdguardTeam/AdGuardHome/internal/configmgr"
	"github.com/AdguardTeam/dnsproxy/upstream"
	yaml "go.yaml.in/yaml/v4"
	"golang.org/x/crypto/bcrypt"
)

var discardLogger = slog.New(slog.DiscardHandler)

type tlsReloadIn struct {
	Cert1 []byte `json:"cert1"`
	Key1  []byte `json:"key1"`
	Cert2 []byte `json:"cert2"`
	Key2  []byte `json:"key2"`
}

type tlsValidateIn struct {
	Certificate []byte `json:"cert"`
	PrivateKey  []byte `json:"key"`
	Root        []byte `json:"root"`
	ServerName  string `json:"server_name,omitempty"`
}

var tlsInit sync.Once

func initTLS(ctx context.Context) {
	tlsInit.Do(func() { aghtls.Init(ctx, slog.New(slog.DiscardHandler)) })
}

func inspect(req request) (res answer[any]) {
	// A panic of the production code is a result too.
	defer func() {
		if r := recover(); r != nil {
			res = answer[any]{Err: fmt.Sprintf("panic: %v", r)}
		}
	}()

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
	case "bootstrap":
		boots, bErr := aghnet.ParseBootstraps(req.Values, &upstream.Options{Logger: discardLogger})
		if bErr != nil {
			return nil, bErr
		}
		addrs := make([]string, len(boots))
		for i, b := range boots {
			addrs[i] = b.Address()
			_ = b.Close()
		}

		return addrs, nil
	case "sessions":
		return runSessions(req)
	case "hosts_file":
		return hostsContainerResult(
			fstest.MapFS{"hosts": &fstest.MapFile{Data: req.Body}},
			newLocalHostsWatcher(nil),
			"hosts",
		)
	case "tls_corpus":
		return runTLSCorpus()
	case "tls_reload":
		if req.TLSReload == nil {
			return nil, fmt.Errorf("missing tls_reload payload")
		}

		return runTLSReload(*req.TLSReload)
	case "tls_validate":
		if req.TLSValidate == nil {
			return nil, fmt.Errorf("missing tls_validate payload")
		}

		return runTLSValidation(*req.TLSValidate)
	case "home_config":
		return runHomeConfig(req.Body)
	case "load":
		return runLoad(req)
	case "yaml":
		return runYAML(req.Body)
	case "bcrypt":
		return bcrypt.CompareHashAndPassword(req.Body, req.DBFile) == nil, nil
	case "bcrypt_hash":
		hash, hErr := bcrypt.GenerateFromPassword(req.Body, bcrypt.MinCost)

		return string(hash), hErr
	case "user_db":
		return runUserDB()
	case "aghnet_local":
		return runAghnetLocalCases()
	case "hosts_local":
		return runHostsLocalCases()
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
	case "doh":
		return decodeConfig[*configmgr.DoHConfig](req.Body)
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
