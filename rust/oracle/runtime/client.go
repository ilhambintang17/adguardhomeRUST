package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/arpdb"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/AdGuardHome/internal/whois"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/timeutil"
)

type persistentIn struct {
	Name                  string   `json:"name"`
	UID                   string   `json:"uid,omitempty"`
	IDs                   []string `json:"ids"`
	Tags                  []string `json:"tags,omitempty"`
	Upstreams             []string `json:"upstreams,omitempty"`
	UpstreamsCacheSize    uint32   `json:"upstreams_cache_size,omitempty"`
	UpstreamsCacheEnabled bool     `json:"upstreams_cache_enabled,omitempty"`
	UseOwnSettings        bool     `json:"use_own_settings,omitempty"`
	FilteringEnabled      bool     `json:"filtering_enabled,omitempty"`
	SafeBrowsingEnabled   bool     `json:"safe_browsing_enabled,omitempty"`
	ParentalEnabled       bool     `json:"parental_enabled,omitempty"`
	SafeSearchEnabled     bool     `json:"safe_search_enabled,omitempty"`
	UseOwnBlockedServices bool     `json:"use_own_blocked_services,omitempty"`
	BlockedServices       []string `json:"blocked_services,omitempty"`
	IgnoreQueryLog        bool     `json:"ignore_querylog,omitempty"`
	IgnoreStatistics      bool     `json:"ignore_statistics,omitempty"`
}

type dhcpLeaseIn struct {
	IP       string `json:"ip"`
	Hostname string `json:"hostname"`
	MAC      string `json:"mac"`
}

type arpNeighborIn struct {
	IP   string `json:"ip"`
	MAC  string `json:"mac"`
	Name string `json:"name,omitempty"`
}

type clientStep struct {
	Op           string        `json:"op"`
	Client       *persistentIn `json:"client,omitempty"`
	TargetName   string        `json:"target_name,omitempty"`
	ID           string        `json:"id,omitempty"`
	ClientID     string        `json:"client_id,omitempty"`
	IP           string        `json:"ip,omitempty"`
	Host         string        `json:"host,omitempty"`
	Orgname      string        `json:"orgname,omitempty"`
	WhoisReplies []string      `json:"whois_replies,omitempty"`
}

type clientReq struct {
	InitialClients []persistentIn  `json:"initial_clients,omitempty"`
	DHCPLeases     []dhcpLeaseIn   `json:"dhcp_leases,omitempty"`
	ARPNeighbors   []arpNeighborIn `json:"arp_neighbors,omitempty"`
	Steps          []clientStep    `json:"steps"`
}

type persistentOut struct {
	Name                  string   `json:"name"`
	UID                   string   `json:"uid"`
	IDs                   []string `json:"ids"`
	Tags                  []string `json:"tags"`
	Upstreams             []string `json:"upstreams"`
	UseOwnSettings        bool     `json:"use_own_settings"`
	FilteringEnabled      bool     `json:"filtering_enabled"`
	SafeBrowsingEnabled   bool     `json:"safe_browsing_enabled"`
	ParentalEnabled       bool     `json:"parental_enabled"`
	SafeSearchEnabled     bool     `json:"safe_search_enabled"`
	UseOwnBlockedServices bool     `json:"use_own_blocked_services"`
	BlockedServices       []string `json:"blocked_services"`
	IgnoreQueryLog        bool     `json:"ignore_querylog"`
	IgnoreStatistics      bool     `json:"ignore_statistics"`
}

type runtimeOut struct {
	IP      string `json:"ip"`
	Source  string `json:"source"`
	Host    string `json:"host"`
	Orgname string `json:"orgname,omitempty"`
	Country string `json:"country,omitempty"`
	City    string `json:"city,omitempty"`
}

type clientOut struct {
	Steps      []answer        `json:"steps"`
	Persistent []persistentOut `json:"persistent"`
	Runtime    []runtimeOut    `json:"runtime"`
}

type mockDHCP struct {
	byIP   map[netip.Addr]dhcpLeaseIn
	byHost map[string]netip.Addr
	leases []*dhcpsvc.Lease
}

func newMockDHCP(in []dhcpLeaseIn) (*mockDHCP, error) {
	m := &mockDHCP{
		byIP:   make(map[netip.Addr]dhcpLeaseIn, len(in)),
		byHost: make(map[string]netip.Addr, len(in)),
	}
	for _, l := range in {
		ip, err := netip.ParseAddr(l.IP)
		if err != nil {
			return nil, fmt.Errorf("dhcp ip %q: %w", l.IP, err)
		}
		mac, err := net.ParseMAC(l.MAC)
		if err != nil {
			return nil, fmt.Errorf("dhcp mac %q: %w", l.MAC, err)
		}
		m.byIP[ip] = l
		if l.Hostname != "" {
			m.byHost[strings.ToLower(l.Hostname)] = ip
		}
		m.leases = append(m.leases, &dhcpsvc.Lease{
			IP:       ip,
			Hostname: l.Hostname,
			HWAddr:   mac,
			IsStatic: true,
		})
	}
	return m, nil
}

func (m *mockDHCP) Leases() []*dhcpsvc.Lease { return m.leases }
func (m *mockDHCP) HostByIP(ip netip.Addr) string {
	return m.byIP[ip].Hostname
}
func (m *mockDHCP) IPByHost(host string) netip.Addr {
	return m.byHost[strings.ToLower(host)]
}
func (m *mockDHCP) MACByIP(ip netip.Addr) net.HardwareAddr {
	l, ok := m.byIP[ip]
	if !ok {
		return nil
	}
	mac, _ := net.ParseMAC(l.MAC)
	return mac
}
func (m *mockDHCP) Enabled() bool { return len(m.leases) > 0 }

type mockARPDB struct {
	neighbors []*arp.Neighbor
}

func newMockARPDB(in []arpNeighborIn) (*mockARPDB, error) {
	m := &mockARPDB{}
	for _, n := range in {
		ip, err := netip.ParseAddr(n.IP)
		if err != nil {
			return nil, fmt.Errorf("arp ip %q: %w", n.IP, err)
		}
		mac, err := net.ParseMAC(n.MAC)
		if err != nil {
			return nil, fmt.Errorf("arp mac %q: %w", n.MAC, err)
		}
		m.neighbors = append(m.neighbors, &arp.Neighbor{
			Name: n.Name,
			IP:   ip,
			MAC:  mac,
		})
	}
	return m, nil
}

func (m *mockARPDB) Refresh(context.Context) error { return nil }
func (m *mockARPDB) Neighbors() []*arp.Neighbor    { return m.neighbors }

// fixedUIDs returns UIDv7-shaped identifiers in creation order, replacing the
// random ones from client.NewUID.
func fixedUIDs() func() string {
	n := 0

	return func() string {
		n++

		return fmt.Sprintf("00000000-0000-7000-8000-%012d", n)
	}
}

func toPersistent(in persistentIn, nextUID func() string) (*client.Persistent, error) {
	initBlockedServicesOnce()
	p := &client.Persistent{
		Name:                  in.Name,
		Tags:                  append([]string{}, in.Tags...),
		Upstreams:             append([]string{}, in.Upstreams...),
		UpstreamsCacheSize:    in.UpstreamsCacheSize,
		UpstreamsCacheEnabled: in.UpstreamsCacheEnabled,
		UseOwnSettings:        in.UseOwnSettings,
		FilteringEnabled:      in.FilteringEnabled,
		SafeBrowsingEnabled:   in.SafeBrowsingEnabled,
		ParentalEnabled:       in.ParentalEnabled,
		UseOwnBlockedServices: in.UseOwnBlockedServices,
		BlockedServices: &filtering.BlockedServices{
			Schedule: schedule.EmptyWeekly(),
			IDs:      append([]string{}, in.BlockedServices...),
		},
		SafeSearchConf: &filtering.SafeSearchConfig{
			Enabled: in.SafeSearchEnabled,
		},
		IgnoreQueryLog:   in.IgnoreQueryLog,
		IgnoreStatistics: in.IgnoreStatistics,
	}
	uid := in.UID
	if uid == "" {
		uid = nextUID()
	}
	if err := p.UID.UnmarshalText([]byte(uid)); err != nil {
		return nil, err
	}
	if len(in.IDs) > 0 {
		if err := p.SetIDs(in.IDs); err != nil {
			return nil, err
		}
	}
	return p, nil
}

func fromPersistent(p *client.Persistent) persistentOut {
	uidBytes, _ := p.UID.MarshalText()
	var blockedIDs []string
	if p.BlockedServices != nil {
		blockedIDs = append([]string{}, p.BlockedServices.IDs...)
	}
	return persistentOut{
		Name:                  p.Name,
		UID:                   string(uidBytes),
		IDs:                   p.Identifiers(),
		Tags:                  append([]string{}, p.Tags...),
		Upstreams:             append([]string{}, p.Upstreams...),
		UseOwnSettings:        p.UseOwnSettings,
		FilteringEnabled:      p.FilteringEnabled,
		SafeBrowsingEnabled:   p.SafeBrowsingEnabled,
		ParentalEnabled:       p.ParentalEnabled,
		SafeSearchEnabled:     p.SafeSearchConf != nil && p.SafeSearchConf.Enabled,
		UseOwnBlockedServices: p.UseOwnBlockedServices,
		BlockedServices:       blockedIDs,
		IgnoreQueryLog:        p.IgnoreQueryLog,
		IgnoreStatistics:      p.IgnoreStatistics,
	}
}

func runClientScript(ctx context.Context, req clientReq) (out clientOut, err error) {
	nextUID := fixedUIDs()

	var initClients []*client.Persistent
	for _, ic := range req.InitialClients {
		p, pErr := toPersistent(ic, nextUID)
		if pErr != nil {
			return out, pErr
		}
		initClients = append(initClients, p)
	}
	dhcpMock, err := newMockDHCP(req.DHCPLeases)
	if err != nil {
		return out, err
	}
	arpMock, err := newMockARPDB(req.ARPNeighbors)
	if err != nil {
		return out, err
	}

	s, err := client.NewStorage(ctx, &client.StorageConfig{
		BaseLogger:             discardLogger,
		Logger:                 discardLogger,
		Clock:                  timeutil.SystemClock{},
		DHCP:                   dhcpMock,
		ARPDB:                  arpMock,
		InitialClients:         initClients,
		ARPClientsUpdatePeriod: time.Hour,
		RuntimeSourceDHCP:      true,
	})
	if err != nil {
		return out, err
	}
	defer func() { _ = s.Shutdown(ctx) }()
	if req.DHCPLeases != nil {
		s.UpdateDHCP(ctx)
	}

	for _, st := range req.Steps {
		out.Steps = append(out.Steps, execClientStep(ctx, s, nextUID, st))
	}

	s.RangeByName(func(p *client.Persistent) bool {
		out.Persistent = append(out.Persistent, fromPersistent(p))
		return true
	})
	s.RangeRuntime(func(rc *client.Runtime) bool {
		src, host := rc.Info()
		wi := rc.WHOIS()
		ro := runtimeOut{
			IP:     rc.Addr().String(),
			Source: fmt.Sprint(src),
			Host:   host,
		}
		if wi != nil {
			ro.Orgname = wi.Orgname
			ro.Country = wi.Country
			ro.City = wi.City
		}
		out.Runtime = append(out.Runtime, ro)
		return true
	})
	sort.Slice(out.Runtime, func(i, j int) bool {
		return out.Runtime[i].IP < out.Runtime[j].IP
	})
	var _ arpdb.Interface = arpMock
	return out, nil
}

func execClientStep(
	ctx context.Context,
	s *client.Storage,
	nextUID func() string,
	st clientStep,
) answer {
	switch st.Op {
	case "add":
		p, err := toPersistent(*st.Client, nextUID)
		if err != nil {
			return answer{Err: err.Error()}
		}
		return outcome(true, s.Add(ctx, p))
	case "update":
		p, err := toPersistent(*st.Client, nextUID)
		if err != nil {
			return answer{Err: err.Error()}
		}
		return outcome(true, s.Update(ctx, st.TargetName, p))
	case "remove_by_name":
		return outcome(s.RemoveByName(ctx, st.TargetName), nil)
	case "find":
		var params client.FindParams
		if err := params.Set(st.ID); err != nil {
			return answer{Err: err.Error()}
		}
		p, ok := s.Find(&params)
		if !ok {
			return outcome(nil, nil)
		}
		return outcome(fromPersistent(p), nil)
	case "find_loose":
		ip, err := netip.ParseAddr(st.IP)
		if err != nil {
			return answer{Err: err.Error()}
		}
		p, ok := s.FindLoose(ip, st.ClientID)
		if !ok {
			return outcome(nil, nil)
		}
		return outcome(fromPersistent(p), nil)
	case "apply_filtering":
		ip, err := netip.ParseAddr(st.IP)
		if err != nil {
			return answer{Err: err.Error()}
		}
		setts := &filtering.Settings{FilteringEnabled: true}
		s.ApplyClientFiltering(st.ClientID, ip, setts)
		var services []string
		if setts.BlockedServices != nil {
			services = append([]string{}, setts.BlockedServices.IDs...)
		}
		b, _ := json.Marshal(map[string]any{
			"client_name":      setts.ClientName,
			"client_tags":      setts.ClientTags,
			"filtering":        setts.FilteringEnabled,
			"safe_browsing":    setts.SafeBrowsingEnabled,
			"parental":         setts.ParentalEnabled,
			"safe_search":      setts.SafeSearchEnabled,
			"blocked_services": services,
		})
		var v any
		_ = json.Unmarshal(b, &v)
		return outcome(v, nil)
	case "whois_parse":
		ip, err := netip.ParseAddr(st.IP)
		if err != nil {
			return answer{Err: err.Error()}
		}
		idx := 0
		var dialed []string
		w := whois.New(&whois.Config{
			Logger: discardLogger,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				dialed = append(dialed, addr)
				c1, c2 := net.Pipe()
				reply := ""
				if idx < len(st.WhoisReplies) {
					reply = st.WhoisReplies[idx]
					idx++
				}
				go func() {
					defer func() { _ = c2.Close() }()
					buf := make([]byte, 512)
					_, _ = c2.Read(buf)
					_, _ = c2.Write([]byte(reply))
				}()
				return c1, nil
			},
			ServerAddr:      "stub.whois.test",
			Timeout:         time.Second,
			CacheTTL:        time.Minute,
			MaxConnReadSize: 4096,
			MaxRedirects:    3,
			MaxInfoLen:      64,
			CacheSize:       16,
			Port:            43,
		})
		wi, changed := w.Process(ctx, ip)
		return outcome(map[string]any{"info": wi, "changed": changed, "dialed": dialed}, nil)
	default:
		return answer{Err: fmt.Sprintf("unknown client step %q", st.Op)}
	}
}
