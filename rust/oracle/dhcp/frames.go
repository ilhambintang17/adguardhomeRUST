package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"sync"
	"time"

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

type frameResult struct {
	Responses [][]byte         `json:"responses"`
	Leases    []*dhcpsvc.Lease `json:"leases"`
	File      []byte           `json:"file"`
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
			},
		}
	default:
		return result, fmt.Errorf("unknown frame operation %q", req.Op)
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
	db := dhcpsvc.NewJSONDatabase(&dhcpsvc.JSONDatabaseConfig{
		Logger:   logger,
		FilePath: filepath.Join(dir, fileName),
	})
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, err := dhcpsvc.New(ctx, &dhcpsvc.Config{
		Logger:               logger,
		Enabled:              true,
		LocalDomainName:      "local",
		AddressChecker:       dhcpsvc.EmptyAddressChecker{},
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
		manager.dev.in <- frame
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

	result.Leases = ordered(srv.Leases(ctx))
	result.File, err = os.ReadFile(filepath.Join(dir, fileName))
	if errors.Is(err, os.ErrNotExist) {
		err = nil
	}

	return result, err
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
