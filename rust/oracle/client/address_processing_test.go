package clientoracle_test

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"sync/atomic"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtest"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/AdGuardHome/internal/whois"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/timeutil"
)

type addressUpdate struct {
	ip   netip.Addr
	host string
	info *whois.Info
}

type addressUpdater struct{ updates chan addressUpdate }

func (u *addressUpdater) UpdateAddress(_ context.Context, ip netip.Addr, host string, info *whois.Info) {
	u.updates <- addressUpdate{ip: ip, host: host, info: info}
}

func TestClientAddressProcessingOracle(t *testing.T) {
	ip := netip.MustParseAddr("8.8.8.8")
	updater := &addressUpdater{updates: make(chan addressUpdate, 1)}
	p := client.NewDefaultAddrProc(&client.DefaultAddrProcConfig{
		BaseLogger: slogutil.NewDiscardLogger(),
		DialContext: func(context.Context, string, string) (net.Conn, error) {
			clientConn, serverConn := net.Pipe()
			go func() {
				defer serverConn.Close()
				buf := make([]byte, 1024)
				_, _ = serverConn.Read(buf)
				_, _ = serverConn.Write([]byte("OrgName: Example Networks\nCountry: US\n"))
			}()
			return clientConn, nil
		},
		Exchanger: &aghtest.Exchanger{OnExchange: func(context.Context, netip.Addr) (string, time.Duration, error) {
			return "dns-name.example", time.Minute, nil
		}},
		PrivateSubnets: netutil.SubnetSetFunc(netutil.IsLocallyServed),
		AddressUpdater: updater,
		UseRDNS:        true,
		UseWHOIS:       true,
	})
	p.Process(context.Background(), ip)
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}

	select {
	case got := <-updater.updates:
		if got.ip != ip || got.host != "dns-name.example" || got.info == nil || got.info.Orgname != "Example Networks" || got.info.Country != "US" {
			t.Fatalf("address update = %+v", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("address processor did not deliver rDNS and WHOIS update")
	}
}

func TestClientAddressProcessorCloseDoesNotWaitForWorker(t *testing.T) {
	started := make(chan struct{})
	release := make(chan struct{}, 1)
	updated := make(chan struct{})
	p := client.NewDefaultAddrProc(&client.DefaultAddrProcConfig{
		BaseLogger:     slogutil.NewDiscardLogger(),
		PrivateSubnets: netutil.SubnetSetFunc(netutil.IsLocallyServed),
		AddressUpdater: &aghtest.AddressUpdater{OnUpdateAddress: func(
			context.Context,
			netip.Addr,
			string,
			*whois.Info,
		) {
			close(started)
			<-release
			close(updated)
		}},
	})
	defer close(release)

	p.Process(context.Background(), netip.MustParseAddr("192.0.2.1"))
	select {
	case <-started:
	case <-time.After(time.Second):
		t.Fatal("address worker did not start")
	}

	closed := make(chan error, 1)
	go func() { closed <- p.Close() }()
	select {
	case err := <-closed:
		if err != nil {
			t.Fatalf("closing address processor: %v", err)
		}
	case <-time.After(time.Second):
		t.Fatal("Close waited for the worker")
	}
	if err := p.Close(); !errors.Is(err, client.ErrClosed) {
		t.Fatalf("second Close error = %v, want %v", err, client.ErrClosed)
	}

	release <- struct{}{}
	select {
	case <-updated:
	case <-time.After(time.Second):
		t.Fatal("worker did not finish after release")
	}
}

type mutableARPDB struct{ neighbors []*arp.Neighbor }

func (a *mutableARPDB) Refresh(context.Context) error { return nil }
func (a *mutableARPDB) Neighbors() []*arp.Neighbor    { return a.neighbors }

func TestClientARPRefreshOracle(t *testing.T) {
	ctx := context.Background()
	arps := &mutableARPDB{neighbors: []*arp.Neighbor{{
		IP:   netip.MustParseAddr("192.0.2.10"),
		Name: "first-host",
	}}}
	s, err := client.NewStorage(ctx, &client.StorageConfig{
		BaseLogger:             slogutil.NewDiscardLogger(),
		Logger:                 slogutil.NewDiscardLogger(),
		Clock:                  timeutil.SystemClock{},
		DHCP:                   client.EmptyDHCP{},
		ARPDB:                  arps,
		ARPClientsUpdatePeriod: time.Hour,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("shutting down client storage: %v", err)
		}
	}()

	ip1 := netip.MustParseAddr("192.0.2.10")
	if got := s.ClientRuntime(ip1); got == nil {
		t.Fatal("initial ARP neighbor is missing")
	} else if source, host := got.Info(); source != client.SourceARP || host != "first-host" {
		t.Fatalf("initial ARP info = %v, %q", source, host)
	}

	arps.neighbors = []*arp.Neighbor{{IP: netip.MustParseAddr("192.0.2.11"), Name: "second-host"}}
	s.ReloadARP(ctx)
	if got := s.ClientRuntime(ip1); got != nil {
		t.Fatalf("stale ARP neighbor survived refresh: %+v", got)
	}
	if got := s.ClientRuntime(netip.MustParseAddr("192.0.2.11")); got == nil {
		t.Fatal("refreshed ARP neighbor is missing")
	} else if source, host := got.Info(); source != client.SourceARP || host != "second-host" {
		t.Fatalf("refreshed ARP info = %v, %q", source, host)
	}
}

type serializedLeaseDHCP struct {
	ip            netip.Addr
	calls         atomic.Uint32
	firstStarted  chan struct{}
	releaseFirst  chan struct{}
	secondStarted chan struct{}
}

func (d *serializedLeaseDHCP) Leases() []*dhcpsvc.Lease {
	switch d.calls.Add(1) {
	case 1:
		close(d.firstStarted)
		<-d.releaseFirst
		return []*dhcpsvc.Lease{{IP: d.ip, Hostname: "first-snapshot"}}
	case 2:
		close(d.secondStarted)
		return []*dhcpsvc.Lease{{IP: d.ip, Hostname: "second-snapshot"}}
	default:
		panic("unexpected DHCP lease read")
	}
}

func (d *serializedLeaseDHCP) HostByIP(netip.Addr) string          { return "" }
func (d *serializedLeaseDHCP) MACByIP(netip.Addr) net.HardwareAddr { return nil }

func TestClientUpdateDHCPSerializesLeaseReads(t *testing.T) {
	ctx := context.Background()
	ip := netip.MustParseAddr("192.0.2.12")
	dhcp := &serializedLeaseDHCP{
		ip:            ip,
		firstStarted:  make(chan struct{}),
		releaseFirst:  make(chan struct{}),
		secondStarted: make(chan struct{}),
	}
	s, err := client.NewStorage(ctx, &client.StorageConfig{
		BaseLogger:        slogutil.NewDiscardLogger(),
		Logger:            slogutil.NewDiscardLogger(),
		Clock:             timeutil.SystemClock{},
		DHCP:              dhcp,
		RuntimeSourceDHCP: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := s.Shutdown(ctx); err != nil {
			t.Errorf("shutting down client storage: %v", err)
		}
	}()

	firstDone := make(chan struct{})
	go func() {
		s.UpdateDHCP(ctx)
		close(firstDone)
	}()
	select {
	case <-dhcp.firstStarted:
	case <-time.After(time.Second):
		t.Fatal("first DHCP refresh did not read leases")
	}

	secondReady := make(chan struct{})
	startSecond := make(chan struct{})
	secondDone := make(chan struct{})
	go func() {
		close(secondReady)
		<-startSecond
		s.UpdateDHCP(ctx)
		close(secondDone)
	}()
	<-secondReady
	// The worker waits at this gate until the first refresh is blocked in Leases.
	close(startSecond)

	readOverlapped := false
	select {
	case <-dhcp.secondStarted:
		readOverlapped = true
	case <-time.After(2 * time.Second):
	}
	close(dhcp.releaseFirst)

	for name, done := range map[string]<-chan struct{}{"first": firstDone, "second": secondDone} {
		select {
		case <-done:
		case <-time.After(time.Second):
			t.Fatalf("%s DHCP refresh did not finish", name)
		}
	}
	if readOverlapped {
		t.Fatal("second DHCP refresh read leases before the first refresh finished")
	}
	if got := s.ClientRuntime(ip); got == nil {
		t.Fatal("runtime client is missing")
	} else if source, host := got.Info(); source != client.SourceDHCP || host != "second-snapshot" {
		t.Fatalf("final DHCP runtime info = %v, %q", source, host)
	}
}
