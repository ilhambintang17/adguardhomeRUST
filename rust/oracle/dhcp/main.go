// Command dhcp exercises the Go lease index and both on-disk readers without
// opening a network device.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"slices"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpd"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
)

type request struct {
	Op                 string                     `json:"op"`
	Lease              *dhcpsvc.Lease             `json:"lease"`
	File               []byte                     `json:"file"`
	Steps              []step                     `json:"steps"`
	Calls              []httpCall                 `json:"calls"`
	Frame              []byte                     `json:"frame"`
	Frames             [][]byte                   `json:"frames"`
	NoResponse         []bool                     `json:"no_response"`
	InitialLeases      []*dhcpsvc.Lease           `json:"initial_leases"`
	AddressUnavailable []netip.Addr               `json:"address_unavailable"`
	V4Options          []frameV4Option            `json:"v4_options"`
	V6Options          []frameV6Option            `json:"v6_options"`
	Validation         *frameValidationConfig     `json:"validation"`
	ICMPValidation     *frameICMPValidationConfig `json:"icmp_validation"`
	ICMP               *icmpScript                `json:"icmp"`
	Actions            []frameAction              `json:"actions"`
	Lookups            []lookupQuery              `json:"lookups"`
	RangeStart         netip.Addr                 `json:"range_start"`
	RangeEnd           netip.Addr                 `json:"range_end"`
}

type answer struct {
	OK  *any   `json:"ok,omitempty"`
	Err string `json:"err,omitempty"`
}

const fileName = "leases.json"

var logger = slog.New(slog.DiscardHandler)

func outcome(v any, err error) (res answer) {
	if err != nil {
		return answer{Err: err.Error()}
	}

	return answer{OK: &v}
}

func ordered(leases []*dhcpsvc.Lease) (ls []*dhcpsvc.Lease) {
	slices.SortFunc(leases, func(a, b *dhcpsvc.Lease) int { return a.IP.Compare(b.IP) })

	return leases
}

func legacyDB(ctx context.Context, dir string) (leases []*dhcpsvc.Lease, err error) {
	srv, err := dhcpd.Create(ctx, &dhcpd.ServerConfig{
		Logger:       logger,
		DataDir:      dir,
		ConfModifier: agh.EmptyConfigModifier{},
		Conf4: dhcpd.V4ServerConf{
			GatewayIP:  netip.MustParseAddr("192.0.2.1"),
			SubnetMask: netip.MustParseAddr("255.255.255.0"),
			RangeStart: netip.MustParseAddr("192.0.2.100"),
			RangeEnd:   netip.MustParseAddr("192.0.2.200"),
		},
	})
	if err != nil {
		return nil, err
	}

	return ordered(srv.Leases()), nil
}

func withDataDir(ctx context.Context, req request, dir string) (v any, err error) {
	path := filepath.Join(dir, fileName)
	if req.File != nil {
		if err = os.WriteFile(path, req.File, 0o600); err != nil {
			return nil, err
		}
	}
	if req.Op == "legacy_db" {
		return legacyDB(ctx, dir)
	}

	db := dhcpsvc.NewJSONDatabase(&dhcpsvc.JSONDatabaseConfig{Logger: logger, FilePath: path})
	if req.Op == "service_db" {
		leases, err := db.Load(ctx)

		return ordered(leases), err
	}

	return executeScript(ctx, db, path, req.Steps)
}

func execute(ctx context.Context, req request) (v any, err error) {
	switch req.Op {
	case "validate_lease":
		if err = req.Lease.Validate(); err != nil {
			return nil, err
		}

		return req.Lease.IsBlocked(), nil
	case "validate_v4", "validate_v6", "validate_service", "validate_legacy_v4":
		return validateFrameConfig(req.Op, req.Validation)
	case "validate_icmp_checker", "validate_icmp_dialer":
		return validateICMPConfig(req.Op, req.ICMPValidation)
	case "legacy_db", "service_db", "script":
		dir, dirErr := os.MkdirTemp("", "agh-dhcp-oracle-")
		if dirErr != nil {
			return nil, dirErr
		}
		defer func() {
			cleanupErr := os.RemoveAll(dir)
			if err == nil {
				err = cleanupErr
			}
		}()

		return withDataDir(ctx, req, dir)
	case "http_routes", "http":
		dir, dirErr := os.MkdirTemp("", "agh-dhcp-http-oracle-")
		if dirErr != nil {
			return nil, dirErr
		}
		defer func() {
			cleanupErr := os.RemoveAll(dir)
			if err == nil {
				err = cleanupErr
			}
		}()

		return executeHTTP(ctx, req, dir)
	case "icmp_check":
		return executeICMP(ctx, req.ICMP)
	case "v4_frame", "v6_frame":
		return executeFrame(ctx, req)
	default:
		return nil, fmt.Errorf("unknown operation %q", req.Op)
	}
}

func run(ctx context.Context, in io.Reader, out io.Writer) (err error) {
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), 8<<20)
	enc := json.NewEncoder(out)
	for lines.Scan() {
		var req request
		var res answer
		if err = json.Unmarshal(lines.Bytes(), &req); err != nil {
			res.Err = err.Error()
		} else if req.Op == "legacy" {
			res = outcome(executeLegacy(ctx, lines.Bytes()))
		} else {
			res = outcome(execute(ctx, req))
		}
		if err = enc.Encode(res); err != nil {
			return err
		}
	}

	return lines.Err()
}

func main() {
	err := run(context.Background(), os.Stdin, os.Stdout)
	if err = errors.Join(err, legacy.close()); err != nil {
		fmt.Fprintln(os.Stderr, "dhcp oracle:", err)
		os.Exit(1)
	}
}
