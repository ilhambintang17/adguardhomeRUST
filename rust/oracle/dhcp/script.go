package main

import (
	"context"
	"fmt"
	"net/netip"
	"os"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/golibs/testutil/faketime"
)

type step struct {
	Op    string         `json:"op"`
	Lease *dhcpsvc.Lease `json:"lease"`
	IP    netip.Addr     `json:"ip"`
	Host  string         `json:"host"`
}

type scriptResult struct {
	Steps []answer `json:"steps"`
	File  []byte   `json:"file"`
}

func serviceConfig(db dhcpsvc.Database) (conf *dhcpsvc.Config) {
	clock := &faketime.Clock{OnNow: func() time.Time {
		return time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)
	}}

	return &dhcpsvc.Config{
		Logger:               logger,
		Enabled:              true,
		LocalDomainName:      "local",
		AddressChecker:       dhcpsvc.EmptyAddressChecker{},
		NetworkDeviceManager: dhcpsvc.EmptyNetworkDeviceManager{},
		Database:             db,
		Interfaces: map[string]*dhcpsvc.InterfaceConfig{"test0": {
			IPv4: &dhcpsvc.IPv4Config{
				Clock:         clock,
				Enabled:       true,
				GatewayIP:     netip.MustParseAddr("192.0.2.1"),
				SubnetMask:    netip.MustParseAddr("255.255.255.0"),
				RangeStart:    netip.MustParseAddr("192.0.2.100"),
				RangeEnd:      netip.MustParseAddr("192.0.2.200"),
				LeaseDuration: 24 * time.Hour,
				ReadTimeout:   time.Second,
			},
			IPv6: &dhcpsvc.IPv6Config{
				Clock:         clock,
				Enabled:       true,
				SubnetPrefix:  netip.MustParsePrefix("2001:db8::/64"),
				RangeStart:    netip.MustParseAddr("2001:db8::100"),
				RangeEnd:      netip.MustParseAddr("2001:db8::1ff"),
				LeaseDuration: 24 * time.Hour,
				ReadTimeout:   time.Second,
			},
		}},
	}
}

func executeStep(ctx context.Context, srv *dhcpsvc.DHCPServer, st step) (v any, err error) {
	switch st.Op {
	case "add", "update", "remove":
		// The service's RemoveLease accepts a loaded blocked lease, whose
		// hostname is empty by design.  Keep add and update validation here,
		// but let remove mirror that direct service behavior.
		if st.Op != "remove" {
			if err = st.Lease.Validate(); err != nil {
				return nil, err
			}
		}
		switch st.Op {
		case "add":
			return true, srv.AddLease(ctx, st.Lease)
		case "update":
			return true, srv.UpdateStaticLease(ctx, st.Lease)
		default:
			return true, srv.RemoveLease(ctx, st.Lease)
		}
	case "list":
		return ordered(srv.Leases(ctx)), nil
	case "ip":
		return srv.IPByHost(ctx, st.Host), nil
	case "host":
		return srv.HostByIP(ctx, st.IP), nil
	case "mac":
		return srv.MACByIP(ctx, st.IP), nil
	case "reset":
		return true, srv.Reset(ctx)
	default:
		return nil, fmt.Errorf("unknown step %q", st.Op)
	}
}

func executeScript(ctx context.Context, db dhcpsvc.Database, path string, steps []step) (v any, err error) {
	conf := serviceConfig(db)
	if err = conf.Validate(); err != nil {
		return nil, err
	}
	srv, err := dhcpsvc.New(ctx, conf)
	if err != nil {
		return nil, err
	}
	result := scriptResult{Steps: make([]answer, 0, len(steps))}
	for _, st := range steps {
		result.Steps = append(result.Steps, outcome(executeStep(ctx, srv, st)))
	}
	result.File, err = os.ReadFile(path)
	if os.IsNotExist(err) {
		err = nil
	}
	if err != nil {
		return result, err
	}
	result.File, err = canonicalDB(result.File)

	return result, err
}
