package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpd"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/golibs/testutil/faketime"
	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

const (
	frameIfaceName = "oracle0"
	frameServerMAC = "00:00:5e:00:53:ff"
	frameReadWait  = 100 * time.Millisecond
)

type frameV4Option struct {
	Code   layers.DHCPOpt `json:"code"`
	Data   []byte         `json:"data"`
	Length *uint8         `json:"length,omitempty"`
}

type frameV6Option struct {
	Code   layers.DHCPv6Opt `json:"code"`
	Data   []byte           `json:"data"`
	Length *uint16          `json:"length,omitempty"`
}

type frameValidationConfig struct {
	Enabled                 bool                 `json:"enabled"`
	Clock                   bool                 `json:"clock"`
	GatewayIP               string               `json:"gateway_ip"`
	SubnetMask              string               `json:"subnet_mask"`
	RangeStart              string               `json:"range_start"`
	RangeEnd                string               `json:"range_end"`
	SubnetPrefix            string               `json:"subnet_prefix"`
	LeaseDurationSeconds    int64                `json:"lease_duration_seconds"`
	ReadTimeoutMilliseconds int64                `json:"read_timeout_milliseconds"`
	Options4                []frameV4Option      `json:"options4"`
	Options6                []frameV6Option      `json:"options6"`
	LocalDomainName         string               `json:"local_domain_name"`
	InterfaceName           string               `json:"interface_name"`
	Interfaces              []frameValidateIface `json:"interfaces"`
	Missing                 []string             `json:"missing"`
}

type frameICMPValidationConfig struct {
	Clock               bool  `json:"clock"`
	Dialer              bool  `json:"dialer"`
	Logger              bool  `json:"logger"`
	TimeoutMilliseconds int64 `json:"timeout_milliseconds"`
}

type frameValidateIface struct {
	Name    string                 `json:"name"`
	Present bool                   `json:"present"`
	V4      *frameValidationConfig `json:"v4"`
	V6      *frameValidationConfig `json:"v6"`
}

type frameResult struct {
	Responses     [][]byte         `json:"responses"`
	Leases        []*dhcpsvc.Lease `json:"leases"`
	File          []byte           `json:"file"`
	AddressChecks []netip.Addr     `json:"address_checks,omitempty"`
	// Errors has the error records logged while handling each frame.
	Errors  [][]string     `json:"errors"`
	Actions []answer       `json:"actions,omitempty"`
	Lookups []lookupResult `json:"lookups,omitempty"`
}

// frameAction is a lease change made between two frames.
type frameAction struct {
	step
	BeforeFrame int `json:"before_frame"`
}

type lookupQuery struct {
	IP   netip.Addr `json:"ip"`
	Host string     `json:"host"`
}

type lookupResult struct {
	Host string     `json:"host"`
	IP   netip.Addr `json:"ip"`
	MAC  string     `json:"mac"`
}

type frameAddressChecker struct {
	unavailable map[netip.Addr]struct{}
	checks      []netip.Addr
}

var _ dhcpsvc.AddressChecker = (*frameAddressChecker)(nil)

func (c *frameAddressChecker) IsAvailable(_ context.Context, ip netip.Addr) (bool, error) {
	c.checks = append(c.checks, ip)
	_, unavailable := c.unavailable[ip]

	return !unavailable, nil
}

type frameDeviceManager struct {
	addr netip.Addr
	dev  *frameDevice
}

var _ dhcpsvc.NetworkDeviceManager = (*frameDeviceManager)(nil)

func (m *frameDeviceManager) Open(
	_ context.Context,
	conf *dhcpsvc.NetworkDeviceConfig,
) (dhcpsvc.NetworkDevice, error) {
	if conf.Name != frameIfaceName {
		return nil, fmt.Errorf("unexpected network device %q", conf.Name)
	}
	if m.dev != nil {
		return nil, errors.New("network device opened more than once")
	}

	m.dev = &frameDevice{
		addr:    m.addr,
		readFor: conf.ReadTimeout,
		in:      make(chan []byte, 1),
		out:     make(chan []byte, 1),
		done:    make(chan struct{}),
	}

	return m.dev, nil
}

type frameDevice struct {
	addr    netip.Addr
	readFor time.Duration
	in      chan []byte
	out     chan []byte
	done    chan struct{}
	close   sync.Once
}

var _ dhcpsvc.NetworkDevice = (*frameDevice)(nil)

func (d *frameDevice) ReadPacketData() ([]byte, gopacket.CaptureInfo, error) {
	timer := time.NewTimer(d.readFor)
	defer timer.Stop()
	select {
	case data := <-d.in:
		copyData := append([]byte(nil), data...)
		return copyData, gopacket.CaptureInfo{Length: len(copyData), CaptureLength: len(copyData)}, nil
	case <-timer.C:
		return nil, gopacket.CaptureInfo{}, context.DeadlineExceeded
	case <-d.done:
		return nil, gopacket.CaptureInfo{}, net.ErrClosed
	}
}

func (d *frameDevice) Close() error {
	d.close.Do(func() { close(d.done) })
	return nil
}

func (d *frameDevice) Addresses() []netip.Addr { return []netip.Addr{d.addr} }

func (d *frameDevice) HardwareAddr() net.HardwareAddr {
	return net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff}
}

func (d *frameDevice) LinkType() layers.LinkType { return layers.LinkTypeEthernet }

func (d *frameDevice) WritePacketData(data []byte) error {
	copyData := append([]byte(nil), data...)
	select {
	case d.out <- copyData:
		return nil
	case <-d.done:
		return net.ErrClosed
	}
}

func executeFrame(_ context.Context, req request) (result frameResult, err error) {
	frames := req.Frames
	if len(frames) == 0 && len(req.Frame) > 0 {
		frames = [][]byte{req.Frame}
	}
	if len(frames) == 0 {
		return result, errors.New("empty ethernet frame")
	}

	family := req.Op
	var (
		localAddr netip.Addr
		ifaceConf *dhcpsvc.InterfaceConfig
	)
	clock := &faketime.Clock{OnNow: func() time.Time {
		return time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)
	}}
	switch family {
	case "v4_frame":
		localAddr = netip.MustParseAddr("192.0.2.2")
		ifaceConf = &dhcpsvc.InterfaceConfig{
			IPv4: &dhcpsvc.IPv4Config{
				Clock:         clock,
				Enabled:       true,
				GatewayIP:     netip.MustParseAddr("192.0.2.1"),
				SubnetMask:    netip.MustParseAddr("255.255.255.0"),
				RangeStart:    netip.MustParseAddr("192.0.2.100"),
				RangeEnd:      netip.MustParseAddr("192.0.2.200"),
				LeaseDuration: 24 * time.Hour,
				ReadTimeout:   frameReadWait,
				Options:       frameOptions4(req.V4Options),
			},
			IPv6: &dhcpsvc.IPv6Config{Enabled: false},
		}
	case "v6_frame":
		localAddr = netip.MustParseAddr("2001:db8::1")
		ifaceConf = &dhcpsvc.InterfaceConfig{
			IPv4: &dhcpsvc.IPv4Config{Enabled: false},
			IPv6: &dhcpsvc.IPv6Config{
				Clock:         clock,
				Enabled:       true,
				SubnetPrefix:  netip.MustParsePrefix("2001:db8::/64"),
				RangeStart:    netip.MustParseAddr("2001:db8::100"),
				RangeEnd:      netip.MustParseAddr("2001:db8::1ff"),
				LeaseDuration: 24 * time.Hour,
				ReadTimeout:   frameReadWait,
				Options:       frameOptions6(req.V6Options),
			},
		}
	default:
		return result, fmt.Errorf("unknown frame operation %q", req.Op)
	}

	if req.RangeStart.IsValid() {
		if ifaceConf.IPv4.Enabled {
			ifaceConf.IPv4.RangeStart, ifaceConf.IPv4.RangeEnd = req.RangeStart, req.RangeEnd
		} else {
			ifaceConf.IPv6.RangeStart, ifaceConf.IPv6.RangeEnd = req.RangeStart, req.RangeEnd
		}
	}

	dir, err := os.MkdirTemp("", "agh-dhcp-frame-oracle-")
	if err != nil {
		return result, err
	}
	defer func() {
		cleanupErr := os.RemoveAll(dir)
		if err == nil {
			err = cleanupErr
		}
	}()

	manager := &frameDeviceManager{addr: localAddr}
	addressChecker := dhcpsvc.AddressChecker(dhcpsvc.EmptyAddressChecker{})
	var injectedChecker *frameAddressChecker
	if req.AddressUnavailable != nil {
		injectedChecker = &frameAddressChecker{unavailable: make(map[netip.Addr]struct{}, len(req.AddressUnavailable))}
		for _, ip := range req.AddressUnavailable {
			injectedChecker.unavailable[ip] = struct{}{}
		}
		addressChecker = injectedChecker
	}
	db := dhcpsvc.NewJSONDatabase(&dhcpsvc.JSONDatabaseConfig{
		Logger:   logger,
		FilePath: filepath.Join(dir, fileName),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	if len(req.InitialLeases) > 0 {
		if err = db.Store(ctx, req.InitialLeases); err != nil {
			return result, fmt.Errorf("storing initial leases: %w", err)
		}
	}
	sink := &errorSink{}
	srv, err := dhcpsvc.New(ctx, &dhcpsvc.Config{
		Logger:               slog.New(sink),
		Enabled:              true,
		LocalDomainName:      "local",
		AddressChecker:       addressChecker,
		NetworkDeviceManager: manager,
		Database:             db,
		Interfaces: map[string]*dhcpsvc.InterfaceConfig{
			frameIfaceName: ifaceConf,
		},
	})
	if err != nil {
		return result, err
	}
	if err = srv.Start(ctx); err != nil {
		return result, err
	}
	if manager.dev == nil {
		return result, errors.New("network device was not opened")
	}

	result.Responses = make([][]byte, 0, len(frames))
	for i, frame := range frames {
		for _, a := range req.Actions {
			if a.BeforeFrame == i {
				result.Actions = append(result.Actions, outcome(executeStep(ctx, srv, a.step)))
			}
		}
		if i > 0 {
			result.Errors = append(result.Errors, sink.take())
		} else {
			sink.take()
		}
		manager.dev.in <- frame
		if i < len(req.NoResponse) && req.NoResponse[i] {
			select {
			case response := <-manager.dev.out:
				result.Responses = append(result.Responses, response)
			case <-time.After(frameReadWait * 2):
				result.Responses = append(result.Responses, nil)
			}
			continue
		}
		select {
		case response := <-manager.dev.out:
			result.Responses = append(result.Responses, response)
		case <-time.After(2 * time.Second):
			_ = shutdownFrameServer(srv)
			return result, fmt.Errorf("timed out waiting for DHCP response %d", i)
		}
	}
	if err = shutdownFrameServer(srv); err != nil {
		return result, err
	}

	result.Errors = append(result.Errors, sink.take())
	for _, q := range req.Lookups {
		result.Lookups = append(result.Lookups, lookupResult{
			Host: srv.HostByIP(ctx, q.IP),
			IP:   srv.IPByHost(ctx, q.Host),
			MAC:  srv.MACByIP(ctx, q.IP).String(),
		})
	}
	result.Leases = ordered(srv.Leases(ctx))
	if injectedChecker != nil {
		result.AddressChecks = append([]netip.Addr(nil), injectedChecker.checks...)
	}
	result.File, err = os.ReadFile(filepath.Join(dir, fileName))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}
	if err != nil {
		return result, err
	}
	result.File, err = canonicalDB(result.File)

	return result, err
}

func frameOptions4(options []frameV4Option) (result layers.DHCPOptions) {
	for _, option := range options {
		opt := layers.NewDHCPOption(option.Code, option.Data)
		if option.Length != nil {
			opt.Length = *option.Length
		}
		result = append(result, opt)
	}

	return result
}

func frameOptions6(options []frameV6Option) (result layers.DHCPv6Options) {
	for _, option := range options {
		opt := layers.NewDHCPv6Option(option.Code, option.Data)
		if option.Length != nil {
			opt.Length = *option.Length
		}
		result = append(result, opt)
	}

	return result
}

func validateFrameConfig(op string, input *frameValidationConfig) (any, error) {
	switch op {
	case "validate_v4":
		var conf *dhcpsvc.IPv4Config
		if input != nil {
			conf = input.ipv4Config()
		}

		return nil, conf.Validate()
	case "validate_v6":
		var conf *dhcpsvc.IPv6Config
		if input != nil {
			conf = input.ipv6Config()
		}

		return nil, conf.Validate()
	case "validate_service":
		var conf *dhcpsvc.Config
		if input != nil {
			conf = input.serviceConfig()
		}

		return nil, conf.Validate()
	case "validate_legacy_v4":
		if input == nil {
			var conf *dhcpd.V4ServerConf
			return nil, conf.Validate()
		}
		conf := &dhcpd.V4ServerConf{
			GatewayIP:  parseAddrOrZero(input.GatewayIP),
			SubnetMask: parseAddrOrZero(input.SubnetMask),
			RangeStart: parseAddrOrZero(input.RangeStart),
			RangeEnd:   parseAddrOrZero(input.RangeEnd),
		}

		return nil, conf.Validate()
	default:
		return nil, fmt.Errorf("unknown validation operation %q", op)
	}
}

// validateICMPConfig validates the checker and production dialer configs
// without opening a socket.  The fake dialer is only a non-nil dependency for
// validation; its Dial method must never be called here.
func validateICMPConfig(op string, input *frameICMPValidationConfig) (any, error) {
	switch op {
	case "validate_icmp_checker":
		var conf *dhcpsvc.ICMPAddressCheckerConfig
		if input != nil {
			conf = &dhcpsvc.ICMPAddressCheckerConfig{
				Timeout: time.Duration(input.TimeoutMilliseconds) * time.Millisecond,
			}
			if input.Clock {
				conf.Clock = &faketime.Clock{OnNow: func() time.Time {
					return time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)
				}}
			}
			if input.Dialer {
				conf.Dialer = frameICMPDialer{}
			}
			if input.Logger {
				conf.Logger = logger
			}
		}

		return nil, conf.Validate()
	case "validate_icmp_dialer":
		var conf *dhcpsvc.DefaultICMPDialerConfig
		if input != nil {
			conf = &dhcpsvc.DefaultICMPDialerConfig{}
			if input.Logger {
				conf.Logger = logger
			}
		}

		return nil, conf.Validate()
	default:
		return nil, fmt.Errorf("unknown ICMP validation operation %q", op)
	}
}

// frameICMPDialer satisfies the validation dependency without providing any
// network behavior.  Validation cases must not call Dial.
type frameICMPDialer struct{}

func (frameICMPDialer) Dial(context.Context, netip.Addr) (net.PacketConn, net.Addr, error) {
	return nil, nil, errors.New("unexpected ICMP dial in validation oracle")
}

func (c *frameValidationConfig) ipv4Config() (conf *dhcpsvc.IPv4Config) {
	conf = &dhcpsvc.IPv4Config{
		Enabled:       c.Enabled,
		GatewayIP:     parseAddrOrZero(c.GatewayIP),
		SubnetMask:    parseAddrOrZero(c.SubnetMask),
		RangeStart:    parseAddrOrZero(c.RangeStart),
		RangeEnd:      parseAddrOrZero(c.RangeEnd),
		LeaseDuration: time.Duration(c.LeaseDurationSeconds) * time.Second,
		ReadTimeout:   time.Duration(c.ReadTimeoutMilliseconds) * time.Millisecond,
		Options:       frameOptions4(c.Options4),
	}
	if c.Clock {
		conf.Clock = &faketime.Clock{OnNow: func() time.Time {
			return time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)
		}}
	}

	return conf
}

func (c *frameValidationConfig) ipv6Config() (conf *dhcpsvc.IPv6Config) {
	conf = &dhcpsvc.IPv6Config{
		Enabled:       c.Enabled,
		RangeStart:    parseAddrOrZero(c.RangeStart),
		RangeEnd:      parseAddrOrZero(c.RangeEnd),
		SubnetPrefix:  parsePrefixOrZero(c.SubnetPrefix),
		LeaseDuration: time.Duration(c.LeaseDurationSeconds) * time.Second,
		ReadTimeout:   time.Duration(c.ReadTimeoutMilliseconds) * time.Millisecond,
		Options:       frameOptions6(c.Options6),
	}
	if c.Clock {
		conf.Clock = &faketime.Clock{OnNow: func() time.Time {
			return time.Date(2025, 1, 1, 1, 1, 1, 0, time.UTC)
		}}
	}

	return conf
}

func (c *frameValidationConfig) serviceConfig() (conf *dhcpsvc.Config) {
	conf = &dhcpsvc.Config{
		Enabled:              c.Enabled,
		AddressChecker:       dhcpsvc.EmptyAddressChecker{},
		Database:             dhcpsvc.EmptyDatabase{},
		Interfaces:           make(map[string]*dhcpsvc.InterfaceConfig, len(c.Interfaces)),
		Logger:               logger,
		LocalDomainName:      c.LocalDomainName,
		NetworkDeviceManager: dhcpsvc.EmptyNetworkDeviceManager{},
	}
	for _, missing := range c.Missing {
		switch missing {
		case "address_checker":
			conf.AddressChecker = nil
		case "database":
			conf.Database = nil
		case "logger":
			conf.Logger = nil
		case "network_device_manager":
			conf.NetworkDeviceManager = nil
		}
	}
	for _, iface := range c.Interfaces {
		var ifaceConf *dhcpsvc.InterfaceConfig
		if iface.Present || iface.V4 != nil || iface.V6 != nil {
			ifaceConf = &dhcpsvc.InterfaceConfig{}
			if iface.V4 != nil {
				ifaceConf.IPv4 = iface.V4.ipv4Config()
			}
			if iface.V6 != nil {
				ifaceConf.IPv6 = iface.V6.ipv6Config()
			}
		}
		conf.Interfaces[iface.Name] = ifaceConf
	}

	return conf
}

func parseAddrOrZero(s string) (addr netip.Addr) {
	if s == "" {
		return netip.Addr{}
	}

	addr, _ = netip.ParseAddr(s)

	return addr
}

func parsePrefixOrZero(s string) (prefix netip.Prefix) {
	if s == "" {
		return netip.Prefix{}
	}

	prefix, _ = netip.ParsePrefix(s)

	return prefix
}

func shutdownFrameServer(srv *dhcpsvc.DHCPServer) (err error) {
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	err = srv.Shutdown(ctx)
	if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
		return nil
	}

	return err
}
