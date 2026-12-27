// Command diff runs client operations against the real Go code.  It reads one
// case per line, {"ops":[...]}, and writes the results, {"outs":[...]}.  The
// operations are those of gotests.golden.jsonl.
package main

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/whois"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/hostsfile"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/testutil/fakenet"
)

type obj = map[string]any

type clientIn struct {
	Name           string   `json:"name"`
	UID            int      `json:"uid"`
	IDs            []string `json:"ids"`
	Tags           []string `json:"tags"`
	Upstreams      []string `json:"upstreams"`
	UseOwnSettings bool     `json:"use_own_settings"`
	Filtering      bool     `json:"filtering_enabled"`
	Parental       bool     `json:"parental_enabled"`
}

type op struct {
	Op          string              `json:"op"`
	Client      clientIn            `json:"client"`
	Target      string              `json:"target"`
	Name        string              `json:"name"`
	ID          string              `json:"id"`
	ClientID    string              `json:"client_id"`
	IP          string              `json:"ip"`
	Host        string              `json:"host"`
	IDs         []string            `json:"ids"`
	Records     map[string][]string `json:"records"`
	Neighbors   []leaseIn           `json:"neighbors"`
	RefreshErr  string              `json:"refresh_err"`
	Whois       *whois.Info         `json:"whois"`
	Leases      []leaseIn           `json:"leases"`
	HostByIP    map[string]string   `json:"host_by_ip"`
	MACByIP     map[string]string   `json:"mac_by_ip"`
	TimeoutMS   int                 `json:"timeout_ms"`
	DataHex     string              `json:"data_hex"`
	RuntimeDHCP bool                `json:"runtime_source_dhcp"`
}

type leaseIn struct {
	IP   string `json:"ip"`
	Host string `json:"host"`
	Name string `json:"name"`
	MAC  string `json:"mac"`
}

type fakeDHCP struct {
	leases []*dhcpsvc.Lease
	hosts  map[netip.Addr]string
	macs   map[netip.Addr]net.HardwareAddr
}

func (d *fakeDHCP) Leases() []*dhcpsvc.Lease               { return d.leases }
func (d *fakeDHCP) HostByIP(ip netip.Addr) string          { return d.hosts[ip] }
func (d *fakeDHCP) MACByIP(ip netip.Addr) net.HardwareAddr { return d.macs[ip] }

type fakeHosts struct {
	ch chan *hostsfile.DefaultStorage
}

func (h *fakeHosts) Upd() <-chan *hostsfile.DefaultStorage { return h.ch }

type fakeARP struct {
	neighbors []*arp.Neighbor
	err       error
}

func (a *fakeARP) Refresh(context.Context) error { return a.err }
func (a *fakeARP) Neighbors() []*arp.Neighbor    { return a.neighbors }

type env struct {
	s     *client.Storage
	dhcp  *fakeDHCP
	hosts *fakeHosts
	arp   *fakeARP
	confs []any

	whois *whois.Default
	data  []byte
	dials []string
}

func addr(s string) netip.Addr {
	if s == "" {
		return netip.Addr{}
	}

	return netip.MustParseAddr(s)
}

func must[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}

	return v
}

func errObj(err error) obj {
	if err == nil {
		return obj{"err": ""}
	}

	return obj{"err": err.Error()}
}

func persistent(in clientIn) (p *client.Persistent, err error) {
	p = &client.Persistent{
		Name:             in.Name,
		Tags:             slices.Clone(in.Tags),
		Upstreams:        slices.Clone(in.Upstreams),
		BlockedServices:  &filtering.BlockedServices{},
		SafeSearchConf:   &filtering.SafeSearchConfig{},
		UseOwnSettings:   in.UseOwnSettings,
		FilteringEnabled: in.Filtering,
		ParentalEnabled:  in.Parental,
	}
	if in.UID != 0 {
		err = p.UID.UnmarshalText(fmt.Appendf(nil, "00000000-0000-7000-8000-%012d", in.UID))
		if err != nil {
			panic(err)
		}
	}

	return p, p.SetIDs(in.IDs)
}

func nameOf(p *client.Persistent, ok bool) any {
	if !ok {
		return nil
	}

	return p.Name
}

func runtimeView(rc *client.Runtime) any {
	if rc == nil {
		return nil
	}
	src, host := rc.Info()

	return obj{"ip": rc.Addr().String(), "source": src.String(), "host": host, "whois": rc.WHOIS()}
}

func parseID(id string) (out any) {
	defer func() {
		// FindParams.Set panics when IsValidMACString and ParseMAC disagree.
		if recover() != nil {
			out = "panic"
		}
	}()

	p := &client.FindParams{}
	err := p.Set(id)
	res := errObj(err)
	if p.ClientID != "" {
		res["client_id"] = p.ClientID
	}
	if p.RemoteIP.IsValid() {
		res["ip"] = p.RemoteIP.String()
	}
	if p.Subnet.IsValid() {
		res["subnet"] = p.Subnet.String()
	}
	if p.MAC != nil {
		res["mac"] = p.MAC.String()
	}

	return res
}

func (e *env) run(o op) any {
	ctx := context.Background()
	switch o.Op {
	case "new_storage":
		e.dhcp = &fakeDHCP{hosts: map[netip.Addr]string{}, macs: map[netip.Addr]net.HardwareAddr{}}
		e.hosts = &fakeHosts{ch: make(chan *hostsfile.DefaultStorage)}
		e.arp = &fakeARP{}
		e.s = must(client.NewStorage(ctx, &client.StorageConfig{
			BaseLogger:             slogutil.NewDiscardLogger(),
			Logger:                 slogutil.NewDiscardLogger(),
			Clock:                  &clock{},
			DHCP:                   e.dhcp,
			EtcHosts:               e.hosts,
			ARPDB:                  e.arp,
			ARPClientsUpdatePeriod: time.Hour,
			RuntimeSourceDHCP:      o.RuntimeDHCP,
		}))
		// The server sets it at startup; Go dereferences nil without it.
		e.s.UpdateCommonUpstreamConfig(&client.CommonUpstreamConfig{})
		if err := e.s.Start(ctx); err != nil {
			panic(err)
		}
	case "add", "update":
		p, err := persistent(o.Client)
		if err == nil {
			if o.Op == "add" {
				err = e.s.Add(ctx, p)
			} else {
				err = e.s.Update(ctx, o.Target, p)
			}
		}

		return errObj(err)
	case "remove":
		return e.s.RemoveByName(ctx, o.Name)
	case "find":
		p := &client.FindParams{}
		if parseID(o.ID) == "panic" || p.Set(o.ID) != nil {
			return "bad"
		}

		return nameOf(e.s.Find(p))
	case "find_loose":
		return nameOf(e.s.FindLoose(addr(o.IP), o.ID))
	case "range_by_name":
		out := []obj{}
		e.s.RangeByName(func(p *client.Persistent) bool {
			uid := must(p.UID.MarshalText())
			out = append(out, obj{"name": p.Name, "uid": string(uid), "ids": p.Identifiers()})

			return true
		})

		return out
	case "size":
		return e.s.Size()
	case "set_ids":
		return errObj((&client.Persistent{}).SetIDs(o.IDs))
	case "parse_id":
		return parseID(o.ID)
	case "set_hosts":
		hs := must(hostsfile.NewDefaultStorage(ctx, &hostsfile.DefaultStorageConfig{
			Logger: slogutil.NewDiscardLogger(),
		}))
		for ip, names := range o.Records {
			hs.Add(ctx, &hostsfile.Record{Addr: addr(ip), Names: names})
		}
		e.hosts.ch <- hs
		e.hosts.ch <- hs
	case "client_runtime":
		return runtimeView(e.s.ClientRuntime(addr(o.IP)))
	case "range_runtime":
		out := []any{}
		e.s.RangeRuntime(func(rc *client.Runtime) bool {
			out = append(out, runtimeView(rc))

			return true
		})
		slices.SortFunc(out, func(a, b any) int {
			return strings.Compare(a.(obj)["ip"].(string), b.(obj)["ip"].(string))
		})

		return out
	case "reload_arp":
		e.arp.neighbors, e.arp.err = nil, nil
		for _, n := range o.Neighbors {
			e.arp.neighbors = append(e.arp.neighbors, &arp.Neighbor{IP: addr(n.IP), Name: n.Name})
		}
		if o.RefreshErr != "" {
			e.arp.err = errors.Error(o.RefreshErr)
		}
		e.s.ReloadARP(ctx)
	case "update_address":
		e.s.UpdateAddress(ctx, addr(o.IP), o.Host, o.Whois)
	case "set_dhcp":
		e.dhcp.leases = nil
		clear(e.dhcp.hosts)
		clear(e.dhcp.macs)
		for _, l := range o.Leases {
			e.dhcp.leases = append(e.dhcp.leases, &dhcpsvc.Lease{IP: addr(l.IP), Hostname: l.Host})
		}
		for ip, h := range o.HostByIP {
			e.dhcp.hosts[addr(ip)] = h
		}
		for ip, m := range o.MACByIP {
			e.dhcp.macs[addr(ip)] = must(net.ParseMAC(m))
		}
	case "update_dhcp":
		e.s.UpdateDHCP(ctx)
	case "custom_upstream_config":
		conf := e.s.CustomUpstreamConfig(o.ClientID, addr(o.IP))
		if conf == nil {
			return nil
		}
		i := slices.Index(e.confs, any(conf))
		if i < 0 {
			e.confs = append(e.confs, conf)
			i = len(e.confs) - 1
		}

		return i
	case "update_common_upstream_config":
		e.s.UpdateCommonUpstreamConfig(&client.CommonUpstreamConfig{
			UpstreamTimeout: time.Duration(o.TimeoutMS) * time.Millisecond,
		})
	case "apply_filtering":
		setts := &filtering.Settings{FilteringEnabled: true}
		e.s.ApplyClientFiltering(o.ClientID, addr(o.IP), setts)

		return obj{
			"name":      setts.ClientName,
			"tags":      append([]string{}, setts.ClientTags...),
			"filtering": setts.FilteringEnabled,
			"parental":  setts.ParentalEnabled,
		}
	case "whois_process":
		return e.whoisProcess(o)
	default:
		panic("unknown operation " + o.Op)
	}

	return nil
}

// clock never returns the same time twice.
type clock struct{ n int64 }

func (c *clock) Now() time.Time {
	c.n++

	return time.Unix(1_700_000_000+c.n, 0)
}

func (e *env) whoisProcess(o op) any {
	if e.whois == nil {
		e.whois = whois.New(&whois.Config{
			Logger:  slogutil.NewDiscardLogger(),
			Timeout: 5 * time.Second,
			DialContext: func(_ context.Context, _, address string) (net.Conn, error) {
				e.dials = append(e.dials, address)
				rd := strings.NewReader(string(e.data))

				return &fakenet.Conn{
					OnRead:        rd.Read,
					OnWrite:       func(b []byte) (int, error) { return len(b), nil },
					OnClose:       func() error { return nil },
					OnSetDeadline: func(time.Time) error { return nil },
				}, nil
			},
			ServerAddr:      "stub.whois.test",
			Port:            43,
			MaxConnReadSize: 1024,
			MaxRedirects:    3,
			MaxInfoLen:      250,
			CacheSize:       100,
			CacheTTL:        time.Hour,
		})
	}
	e.data, e.dials = must(hex.DecodeString(o.DataHex)), []string{}
	info, changed := e.whois.Process(context.Background(), addr(o.IP))

	return obj{"info": info, "changed": changed, "dials": e.dials}
}

func main() {
	in := bufio.NewReader(os.Stdin)
	out := json.NewEncoder(os.Stdout)
	for {
		line, err := in.ReadBytes('\n')
		if err == io.EOF {
			return
		} else if err != nil {
			panic(err)
		}

		c := struct {
			Ops []op `json:"ops"`
		}{}
		if err = json.Unmarshal(line, &c); err != nil {
			panic(err)
		}

		e := &env{}
		outs := make([]any, 0, len(c.Ops))
		for _, o := range c.Ops {
			outs = append(outs, e.run(o))
		}
		if e.s != nil {
			_ = e.s.Shutdown(context.Background())
		}
		if err = out.Encode(obj{"outs": outs}); err != nil {
			panic(err)
		}
	}
}
