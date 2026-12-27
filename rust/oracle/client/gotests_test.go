package clientoracle_test

// This file replays the internal/client Go tests (and the WHOIS table test)
// against the real Go code and records every operation with its result in
// gotests.golden.jsonl, one case per line.  Set ORACLE_REGEN=1 to rewrite it.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghtest"
	"github.com/AdguardTeam/AdGuardHome/internal/client"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/AdguardTeam/AdGuardHome/internal/whois"
	"github.com/AdguardTeam/golibs/errors"
	"github.com/AdguardTeam/golibs/hostsfile"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/netutil"
	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/testutil/fakenet"
	"github.com/AdguardTeam/golibs/testutil/faketime"
)

type obj = map[string]any

type goCase struct {
	GoTest string `json:"go_test"`
	Case   string `json:"case"`
	Ops    []obj  `json:"ops"`
}

type goRecorder struct{ cases []*goCase }

func (r *goRecorder) add(goTest, name string) (c *goCase) {
	c = &goCase{GoTest: goTest, Case: name}
	r.cases = append(r.cases, c)

	return c
}

// op appends one operation with its result.
func (c *goCase) op(name string, in obj, out any) {
	o := obj{"op": name, "out": out}
	for k, v := range in {
		o[k] = v
	}
	c.Ops = append(c.Ops, o)
}

type testClient struct {
	Name      string   `json:"name"`
	UID       int      `json:"uid"`
	IDs       []string `json:"ids"`
	Tags      []string `json:"tags,omitempty"`
	Upstreams []string `json:"upstreams,omitempty"`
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

// env is a client storage with mutable fakes that records into c.
type env struct {
	t     *testing.T
	c     *goCase
	s     *client.Storage
	dhcp  *fakeDHCP
	hosts *fakeHosts
	arp   *fakeARP
	confs []any
}

type envOpts struct {
	runtimeDHCP bool
	start       bool
	arpPeriod   time.Duration
}

func newEnv(t *testing.T, c *goCase, o envOpts) (e *env) {
	t.Helper()

	now := time.Unix(1_700_000_000, 0)
	e = &env{
		t: t,
		c: c,
		dhcp: &fakeDHCP{
			hosts: map[netip.Addr]string{},
			macs:  map[netip.Addr]net.HardwareAddr{},
		},
		hosts: &fakeHosts{ch: make(chan *hostsfile.DefaultStorage)},
		arp:   &fakeARP{},
	}
	if o.arpPeriod == 0 {
		o.arpPeriod = time.Hour
	}

	s, err := client.NewStorage(context.Background(), &client.StorageConfig{
		BaseLogger: slogutil.NewDiscardLogger(),
		Logger:     slogutil.NewDiscardLogger(),
		Clock: &faketime.Clock{OnNow: func() time.Time {
			now = now.Add(time.Second)

			return now
		}},
		DHCP:                   e.dhcp,
		EtcHosts:               e.hosts,
		ARPDB:                  e.arp,
		ARPClientsUpdatePeriod: o.arpPeriod,
		RuntimeSourceDHCP:      o.runtimeDHCP,
	})
	if err != nil {
		t.Fatal(err)
	}
	e.s = s
	c.op("new_storage", obj{"runtime_source_dhcp": o.runtimeDHCP}, nil)

	if o.start {
		if err = s.Start(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() {
		if err := s.Shutdown(context.Background()); err != nil {
			t.Errorf("shutdown: %v", err)
		}
	})

	return e
}

func uidOf(n int) (uid client.UID) {
	if n != 0 {
		err := uid.UnmarshalText(fmt.Appendf(nil, "00000000-0000-7000-8000-%012d", n))
		if err != nil {
			panic(err)
		}
	}

	return uid
}

func errText(err error) (s string) {
	if err == nil {
		return ""
	}

	return err.Error()
}

// persistent builds a client the way the Go code does, through SetIDs.
func persistent(in testClient) (p *client.Persistent, err error) {
	p = &client.Persistent{
		Name:      in.Name,
		UID:       uidOf(in.UID),
		Tags:      slices.Clone(in.Tags),
		Upstreams: slices.Clone(in.Upstreams),
	}

	return p, p.SetIDs(in.IDs)
}

// write performs add, or update of target when target is not nil, and
// requires the error text to be want.
func (e *env) write(target *string, in testClient, want string) {
	e.t.Helper()

	name, args := "add", obj{"client": in}
	p, err := persistent(in)
	if err == nil {
		if target == nil {
			err = e.s.Add(context.Background(), p)
		} else {
			name, args["target"] = "update", *target
			err = e.s.Update(context.Background(), *target, p)
		}
	}

	if got := errText(err); got != want {
		e.t.Fatalf("%s %q: error %q, want %q", name, in.Name, got, want)
	}
	e.c.op(name, args, obj{"err": errText(err)})
}

func (e *env) add(in testClient, want string) {
	e.t.Helper()
	e.write(nil, in, want)
}

func (e *env) update(target string, in testClient, want string) {
	e.t.Helper()
	e.write(&target, in, want)
}

func (e *env) remove(name string, want bool) {
	e.t.Helper()

	got := e.s.RemoveByName(context.Background(), name)
	if got != want {
		e.t.Fatalf("remove %q = %t", name, got)
	}
	e.c.op("remove", obj{"name": name}, got)
}

func nameOf(p *client.Persistent, ok bool) (v any) {
	if !ok {
		return nil
	}

	return p.Name
}

func (e *env) check(what string, got, want any) {
	e.t.Helper()

	if want == "" {
		want = nil
	}
	if got != want {
		e.t.Fatalf("%s = %v, want %v", what, got, want)
	}
}

func (e *env) find(id, want string) {
	e.t.Helper()

	params := &client.FindParams{}
	if err := params.Set(id); err != nil {
		e.t.Fatal(err)
	}
	got := nameOf(e.s.Find(params))
	e.check("find "+id, got, want)
	e.c.op("find", obj{"id": id}, got)
}

// findLoose takes ip as text; the empty string is the zero address.
func (e *env) findLoose(ip, id, want string) {
	e.t.Helper()

	var addr netip.Addr
	if ip != "" {
		addr = netip.MustParseAddr(ip)
	}
	got := nameOf(e.s.FindLoose(addr, id))
	e.check("find_loose "+ip, got, want)
	e.c.op("find_loose", obj{"ip": ip, "id": id}, got)
}

func (e *env) list() {
	out := []obj{}
	e.s.RangeByName(func(p *client.Persistent) bool {
		uid, _ := p.UID.MarshalText()
		out = append(out, obj{"name": p.Name, "uid": string(uid), "ids": p.Identifiers()})

		return true
	})
	e.c.op("range_by_name", nil, out)
	e.c.op("size", nil, e.s.Size())
}

func runtimeView(rc *client.Runtime) (v any) {
	if rc == nil {
		return nil
	}
	src, host := rc.Info()

	return obj{"ip": rc.Addr().String(), "source": src.String(), "host": host, "whois": rc.WHOIS()}
}

func (e *env) runtime(ip string) {
	e.c.op("client_runtime", obj{"ip": ip}, runtimeView(e.s.ClientRuntime(netip.MustParseAddr(ip))))
}

func (e *env) rangeRuntime() {
	out := []any{}
	e.s.RangeRuntime(func(rc *client.Runtime) bool {
		out = append(out, runtimeView(rc))

		return true
	})
	slices.SortFunc(out, func(a, b any) int {
		return strings.Compare(a.(obj)["ip"].(string), b.(obj)["ip"].(string))
	})
	e.c.op("range_runtime", nil, out)
}

func (e *env) updateAddress(ip, host string, info *whois.Info) {
	e.s.UpdateAddress(context.Background(), netip.MustParseAddr(ip), host, info)
	e.c.op("update_address", obj{"ip": ip, "host": host, "whois": info}, nil)
}

// reloadARP sets the neighbors from ip/name pairs and reloads.
func (e *env) reloadARP(refreshErr string, pairs ...string) {
	e.arp.neighbors, e.arp.err = nil, nil
	in := []obj{}
	for i := 0; i < len(pairs); i += 2 {
		e.arp.neighbors = append(e.arp.neighbors, &arp.Neighbor{
			IP:   netip.MustParseAddr(pairs[i]),
			Name: pairs[i+1],
		})
		in = append(in, obj{"ip": pairs[i], "name": pairs[i+1]})
	}
	if refreshErr != "" {
		e.arp.err = errors.Error(refreshErr)
	}
	e.s.ReloadARP(context.Background())
	e.c.op("reload_arp", obj{"neighbors": in, "refresh_err": refreshErr}, nil)
}

// setHosts sends a new hosts file.  It sends it twice: the second send is
// received only after the first one has been applied.
func (e *env) setHosts(records map[string][]string) {
	e.t.Helper()

	ctx := context.Background()
	hs, err := hostsfile.NewDefaultStorage(ctx, &hostsfile.DefaultStorageConfig{
		Logger: slogutil.NewDiscardLogger(),
	})
	if err != nil {
		e.t.Fatal(err)
	}
	for ip, names := range records {
		hs.Add(ctx, &hostsfile.Record{Addr: netip.MustParseAddr(ip), Names: names})
	}
	for range 2 {
		select {
		case e.hosts.ch <- hs:
		case <-time.After(5 * time.Second):
			e.t.Fatal("hosts update not received")
		}
	}
	e.c.op("set_hosts", obj{"records": records}, nil)
}

type leaseIn struct {
	IP   string `json:"ip"`
	Host string `json:"host"`
	MAC  string `json:"mac"`
}

// setDHCP replaces the fake DHCP data.
func (e *env) setDHCP(leases []leaseIn, hostByIP, macByIP map[string]string) {
	e.t.Helper()

	e.dhcp.leases = nil
	clear(e.dhcp.hosts)
	clear(e.dhcp.macs)
	mac := func(s string) net.HardwareAddr {
		m, err := net.ParseMAC(s)
		if err != nil {
			e.t.Fatal(err)
		}

		return m
	}
	for _, l := range leases {
		e.dhcp.leases = append(e.dhcp.leases, &dhcpsvc.Lease{
			IP:       netip.MustParseAddr(l.IP),
			Hostname: l.Host,
			HWAddr:   mac(l.MAC),
		})
	}
	for ip, h := range hostByIP {
		e.dhcp.hosts[netip.MustParseAddr(ip)] = h
	}
	for ip, m := range macByIP {
		e.dhcp.macs[netip.MustParseAddr(ip)] = mac(m)
	}
	e.c.op("set_dhcp", obj{"leases": leases, "host_by_ip": hostByIP, "mac_by_ip": macByIP}, nil)
}

func (e *env) updateDHCP() {
	e.s.UpdateDHCP(context.Background())
	e.c.op("update_dhcp", nil, nil)
}

// upstreamConf records nil or the number of the distinct configuration object,
// so that reuse and rebuilding are visible.
func (e *env) upstreamConf(id, ip string) {
	var addr netip.Addr
	if ip != "" {
		addr = netip.MustParseAddr(ip)
	}

	var out any
	if conf := e.s.CustomUpstreamConfig(id, addr); conf != nil {
		i := slices.Index(e.confs, any(conf))
		if i < 0 {
			e.confs = append(e.confs, conf)
			i = len(e.confs) - 1
		}
		out = i
	}
	e.c.op("custom_upstream_config", obj{"client_id": id, "ip": ip}, out)
}

func (e *env) commonUpstream(timeout time.Duration) {
	e.s.UpdateCommonUpstreamConfig(&client.CommonUpstreamConfig{UpstreamTimeout: timeout})
	e.c.op("update_common_upstream_config", obj{"timeout_ms": timeout.Milliseconds()}, nil)
}

func parseIDCase(c *goCase, id string) {
	p := &client.FindParams{}
	err := p.Set(id)
	out := obj{"err": errText(err)}
	if p.ClientID != "" {
		out["client_id"] = p.ClientID
	}
	if p.RemoteIP.IsValid() {
		out["ip"] = p.RemoteIP.String()
	}
	if p.Subnet.IsValid() {
		out["subnet"] = p.Subnet.String()
	}
	if p.MAC != nil {
		out["mac"] = p.MAC.String()
	}
	c.op("parse_id", obj{"id": id}, out)
}

// findFixture is the client set shared by TestClientIndex_Find and
// TestStorage_Find.
var findFixture = []testClient{
	{Name: "client1", UID: 1, IDs: []string{"1.1.1.1", "1:2:3::4"}},
	{Name: "client2", UID: 2, IDs: []string{"2.2.2.2", "2.2.2.0/24"}},
	{Name: "client_with_mac", UID: 3, IDs: []string{"11:11:11:11:11:11"}},
	{Name: "client_with_id", UID: 4, IDs: []string{"client-id"}},
	{Name: "client_link_local", UID: 5, IDs: []string{"fe80::/16"}},
}

func storageCases(t *testing.T, r *goRecorder) {
	const linkLocal = "fe80::abcd:abcd:abcd:ab%eth0"

	c := r.add("TestClientIndex_Find+TestStorage_Find", "all")
	e := newEnv(t, c, envOpts{})
	for _, cli := range findFixture {
		e.add(cli, "")
	}
	for _, v := range [][2]string{
		{"1.1.1.1", "client1"}, {"1:2:3::4", "client1"}, {"2.2.2.2", "client2"},
		{"2.2.2.222", "client2"}, {"11:11:11:11:11:11", "client_with_mac"},
		{"11-11-11-11-11-11", "client_with_mac"}, {"1111.1111.1111", "client_with_mac"},
		{"client-id", "client_with_id"}, {"CLIENT-ID", ""},
		{linkLocal, "client_link_local"}, {"2.2.2.0/24", "client2"}, {"2.2.2.0/25", ""},
		{"1.2.3.4", ""},
	} {
		e.find(v[0], v[1])
	}

	c = r.add("TestClientIndex_Find", "precedence")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "broad", UID: 1, IDs: []string{"192.0.2.0/24", "shared-id"}}, "")
	e.add(testClient{Name: "narrow", UID: 2, IDs: []string{"192.0.2.128/25"}}, "")
	e.add(testClient{Name: "exact", UID: 3, IDs: []string{"192.0.2.200"}}, "")
	e.find("192.0.2.200", "exact")
	e.find("192.0.2.201", "narrow")
	e.find("192.0.2.1", "broad")
	e.findLoose("192.0.2.200", "shared-id", "broad")

	// Unmasked prefixes of equal length: the lower prefix address wins,
	// whatever the client names are.
	c = r.add("TestClientIndex_Find", "equal_length_unmasked_subnets")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "aa-low", UID: 1, IDs: []string{"192.0.2.1/24"}}, "")
	e.add(testClient{Name: "zz-high", UID: 2, IDs: []string{"192.0.2.2/24"}}, "")
	e.find("192.0.2.77", "aa-low")

	for _, tc := range []struct{ name, id, msg string }{
		{"ipv4", "1.1.1.1", `uses the same IP "1.1.1.1"`},
		{"subnet", "2.2.2.0/24", `uses the same subnet "2.2.2.0/24"`},
		{"mac", "11:11:11:11:11:11", `uses the same MAC "11:11:11:11:11:11"`},
		{"client_id", "client-id", `uses the same ClientID "client-id"`},
	} {
		c = r.add("TestClientIndex_Clashes", tc.name)
		e = newEnv(t, c, envOpts{})
		e.add(testClient{Name: "first", UID: 1, IDs: []string{tc.id}}, "")
		e.add(
			testClient{Name: "second", UID: 2, IDs: []string{tc.id}},
			`adding client: another client "first" `+tc.msg,
		)
		e.remove("first", true)
		e.add(testClient{Name: "second", UID: 2, IDs: []string{tc.id}}, "")
		e.list()
	}

	for _, tc := range []struct{ name, in string }{
		{"column6", "00:00:5e:00:53:01"},
		{"column8", "02:00:5e:10:00:00:00:01"},
		{"column20", "00:00:00:00:fe:80:00:00:00:00:00:00:02:00:5e:10:00:00:00:01"},
		{"hyphen6", "00-00-5e-00-53-01"},
		{"hyphen8", "02-00-5e-10-00-00-00-01"},
		{"hyphen20", "00-00-00-00-fe-80-00-00-00-00-00-00-02-00-5e-10-00-00-00-01"},
		{"dot6", "0000.5e00.5301"},
		{"dot8", "0200.5e10.0000.0001"},
		{"dot20", "0000.0000.fe80.0000.0000.0000.0200.5e10.0000.0001"},
		{"upper", "AA-BB-CC-DD-EE-FF"},
	} {
		c = r.add("TestMACToKey", tc.name)
		parseIDCase(c, tc.in)
		e = newEnv(t, c, envOpts{})
		e.add(testClient{Name: "mac", UID: 1, IDs: []string{tc.in}}, "")
		e.list()
		e.find(tc.in, "mac")
	}
	c = r.add("TestMACToKey", "three_bytes_rejected")
	parseIDCase(c, "01:02:03")

	const zoned = "fe80::1ff:fe23:4567:890a%eth2"
	const noZone = "fe80::a098:7654:32ef:ff1"
	c = r.add("TestIndex_FindByIPWithoutZone+TestStorage_FindLoose", "all")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "client", UID: 1, IDs: []string{noZone}}, "")
	e.add(testClient{Name: "client_with_zone", UID: 2, IDs: []string{zoned}}, "")
	e.findLoose(noZone, "client_id", "client")
	// The Go tests strip the zone from the argument.
	e.findLoose("fe80::1ff:fe23:4567:890a", "client_id", "client_with_zone")
	e.findLoose("", "client_id", "")
	e.find(zoned, "client_with_zone")
	e.find("fe80::1ff:fe23:4567:890a", "")

	c = r.add("TestStorage_FindLoose", "id_then_dhcp_mac_then_zoneless")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "by-id", UID: 1, IDs: []string{"the-id"}}, "")
	e.add(testClient{Name: "by-mac", UID: 2, IDs: []string{"aa:aa:aa:aa:aa:aa"}}, "")
	e.add(testClient{Name: "by-ip", UID: 3, IDs: []string{"192.0.2.9"}}, "")
	e.setDHCP(nil, nil, map[string]string{"192.0.2.9": "aa:aa:aa:aa:aa:aa"})
	e.findLoose("192.0.2.9", "the-id", "by-id")
	e.findLoose("192.0.2.9", "", "by-mac")
	// find checks the exact IP before the DHCP MAC.
	e.find("192.0.2.9", "by-ip")

	all := []string{"clientA", "clientB", "clientC", "clientD", "clientE"}
	for _, tc := range []struct {
		name string
		n    int
	}{{"basic", 5}, {"nil", 0}, {"one_element", 1}, {"two_elements", 2}} {
		c = r.add("TestClientIndex_RangeByName+TestStorage_RangeByName", tc.name)
		e = newEnv(t, c, envOpts{})
		for i, name := range slices.Backward(all[:tc.n]) {
			e.add(testClient{Name: name, UID: i + 1, IDs: []string{name[len(name)-1:]}}, "")
		}
		e.list()
	}

	// findByName is reachable through RemoveByName and Update.
	c = r.add("TestIndex_FindByName", "all")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "client_existing", UID: 1, IDs: []string{"192.0.2.1"}}, "")
	e.add(testClient{Name: "client_another_existing", UID: 2, IDs: []string{"192.0.2.2"}}, "")
	e.update(
		"client_non_existing",
		testClient{Name: "x", IDs: []string{"192.0.2.3"}},
		`updating client: client "client_non_existing" is not found`,
	)
	e.remove("client_non_existing", false)
	e.remove("client_existing", true)
	e.remove("client_another_existing", true)

	c = r.add("TestIndex_FindByMAC", "all")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "client", UID: 1, IDs: []string{"11:11:11:11:11:11"}}, "")
	e.add(testClient{Name: "another_client", UID: 2, IDs: []string{"22:22:22:22:22:22"}}, "")
	e.find("11:11:11:11:11:11", "client")
	e.find("22:22:22:22:22:22", "another_client")
	e.find("33:33:33:33:33:33", "")

	addCases(t, r)

	c = r.add("TestStorage_RemoveByName", "all")
	e = newEnv(t, c, envOpts{})
	existing := testClient{Name: "existing_name", UID: 1, IDs: []string{"1.2.3.4"}}
	e.add(existing, "")
	e.remove("existing_name", true)
	e.remove("non_existing_client", false)
	e.add(existing, "")
	e.remove("existing_name", true)
	e.remove("existing_name", false)
}

func addCases(t *testing.T, r *goRecorder) {
	c := r.add("TestStorage_Add", "all")
	e := newEnv(t, c, envOpts{})
	tags := e.s.AllowedTags()
	c.op("allowed_tags", nil, tags)
	e.add(testClient{
		Name: "existing_name",
		UID:  1,
		IDs:  []string{"1.2.3.4", "1.2.3.0/24", "existing_client_id_x"},
	}, `setting id: at index 2: invalid clientid "existing_client_id_x": bad hostname label rune '_'`)
	// The Go test stores a ClientID with underscores directly in the struct,
	// which SetIDs rejects; hyphens are used here instead.
	e.add(testClient{
		Name: "existing_name",
		UID:  1,
		IDs:  []string{"1.2.3.4", "1.2.3.0/24", "existing-client-id"},
	}, "")

	const same = `adding client: another client "existing_name" uses the same `
	n := 1
	next := func(name string, id string, tags []string, want string) {
		n++
		e.add(testClient{Name: name, UID: n, IDs: []string{id}, Tags: tags}, want)
	}
	next("basic", "1.1.1.1", nil, "")
	e.add(testClient{Name: "no_uid", UID: 1, IDs: []string{"2.2.2.2"}}, same+"uid")
	next("existing_name", "3.3.3.3", nil, `adding client: another client uses the same name "existing_name"`)
	next("duplicate_ip", "1.2.3.4", nil, same+`IP "1.2.3.4"`)
	next("duplicate_subnet", "1.2.3.0/24", nil, same+`subnet "1.2.3.0/24"`)
	next("duplicate_client_id", "existing-client-id", nil, same+`ClientID "existing-client-id"`)
	next("not_allowed_tag", "4.4.4.4", []string{"not_allowed_tag"}, `adding client: invalid tag: "not_allowed_tag"`)
	next("allowed_tag", "5.5.5.5", []string{"user_admin"}, "")
	next("", "6.6.6.6", nil, "adding client: empty name")
	e.add(testClient{Name: "no_id", UID: 90}, "adding client: id required")
	e.add(testClient{Name: "no_uid", IDs: []string{"7.7.7.7"}}, "adding client: uid required")
	// Validation order and clash order.
	e.add(testClient{}, "adding client: empty name")
	e.add(testClient{Name: "n"}, "adding client: id required")
	e.add(
		testClient{Name: "existing_name", UID: 1, IDs: []string{"1.2.3.4"}},
		same+"uid",
	)
	e.add(testClient{
		Name: "multi",
		UID:  91,
		IDs:  []string{"1.2.3.4", "1.2.3.0/24", "existing-client-id"},
	}, same+`ClientID "existing-client-id"`)
	e.add(testClient{
		Name:      "bad_upstream",
		UID:       92,
		IDs:       []string{"8.8.8.8"},
		Upstreams: []string{"bad://upstream"},
	}, "adding client: invalid upstream servers: parsing error at index 0: cannot prepare the upstream: "+
		`unsupported url scheme: bad`)
	e.list()

	for i, id := range []string{"", "bad id", "-x", "x-", "a.b", "A_b", strings.Repeat("a", 64)} {
		p := &client.Persistent{}
		err := p.SetIDs([]string{"ok", id})
		if err == nil {
			t.Fatalf("SetIDs accepted %q", id)
		}
		r.add("TestStorage_Add", fmt.Sprintf("set_ids_error_%d", i)).
			op("set_ids", obj{"ids": []string{"ok", id}}, obj{"err": err.Error()})
	}

	const upd = `updating client: another client "obstructing_name" uses the same `
	for _, tc := range []struct{ name, newName, id, want string }{
		{"basic", "basic", "1.1.1.1", ""},
		{"duplicate_name", "obstructing_name", "3.3.3.3", `updating client: another client uses the same name "obstructing_name"`},
		{"duplicate_ip", "duplicate_ip", "1.2.3.4", upd + `IP "1.2.3.4"`},
		{"duplicate_subnet", "duplicate_subnet", "1.2.3.0/24", upd + `subnet "1.2.3.0/24"`},
		{"duplicate_client_id", "duplicate_client_id", "obstructing-client-id", upd + `ClientID "obstructing-client-id"`},
		{"empty_name", "", "3.3.3.3", "updating client: empty name"},
	} {
		c = r.add("TestStorage_Update", tc.name)
		e = newEnv(t, c, envOpts{})
		e.add(testClient{Name: "client_name", UID: 1, IDs: []string{"1.1.1.1"}}, "")
		e.add(testClient{
			Name: "obstructing_name",
			UID:  2,
			IDs:  []string{"1.2.3.4", "1.2.3.0/24", "obstructing-client-id"},
		}, "")
		// The new UID is ignored: the stored one is kept.
		e.update("client_name", testClient{Name: tc.newName, UID: 3, IDs: []string{tc.id}}, tc.want)
		e.list()
	}
}

func runtimeCases(t *testing.T, r *goRecorder) {
	c := r.add("TestStorage_Add_hostsfile", "add_update")
	e := newEnv(t, c, envOpts{start: true})
	e.setHosts(map[string][]string{"1.1.1.1": {"client_one", "alias_one"}})
	e.runtime("1.1.1.1")
	e.setHosts(map[string][]string{"2.2.2.2": {"client_two"}})
	e.runtime("2.2.2.2")
	e.runtime("1.1.1.1")
	e.setHosts(map[string][]string{})
	e.rangeRuntime()

	c = r.add("TestStorage_Add_arp", "reload")
	e = newEnv(t, c, envOpts{})
	e.reloadARP("", "1.1.1.1", "client_one")
	e.runtime("1.1.1.1")
	e.reloadARP("", "2.2.2.2", "client_two")
	e.runtime("2.2.2.2")
	e.runtime("1.1.1.1")
	// An empty update keeps the old entries.
	e.reloadARP("")
	e.rangeRuntime()
	// A refresh error replaces the database with an empty one for good.
	e.reloadARP("refresh failed", "3.3.3.3", "client_three")
	e.reloadARP("", "3.3.3.3", "client_three")
	e.rangeRuntime()
	// A neighbor without a name is kept with an empty host.
	c = r.add("TestStorage_Add_arp", "unnamed_neighbor")
	e = newEnv(t, c, envOpts{})
	e.reloadARP("", "1.1.1.1", "")
	e.runtime("1.1.1.1")

	// The periodic update started by Start.
	c = r.add("TestStorage_Add_arp", "periodic")
	ps, err := client.NewStorage(context.Background(), &client.StorageConfig{
		BaseLogger:             slogutil.NewDiscardLogger(),
		Logger:                 slogutil.NewDiscardLogger(),
		DHCP:                   client.EmptyDHCP{},
		ARPDB:                  &lateARP{},
		ARPClientsUpdatePeriod: 10 * time.Millisecond,
	})
	if err != nil {
		t.Fatal(err)
	} else if err = ps.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ps.Shutdown(context.Background()) }()
	ip := netip.MustParseAddr("1.1.1.1")
	for deadline := time.Now().Add(5 * time.Second); ps.ClientRuntime(ip) == nil; {
		if time.Now().After(deadline) {
			t.Fatal("periodic ARP update did not run")
		}
		time.Sleep(time.Millisecond)
	}
	c.Ops = []obj{{"op": "await_periodic_arp", "ip": "1.1.1.1", "out": runtimeView(ps.ClientRuntime(ip))}}

	info := &whois.Info{Country: "AU", Orgname: "Example Org"}
	c = r.add("TestStorage_Add_whois", "new_client")
	e = newEnv(t, c, envOpts{})
	e.updateAddress("1.1.1.1", "", info)
	e.runtime("1.1.1.1")

	c = r.add("TestStorage_Add_whois", "existing_runtime_client")
	e = newEnv(t, c, envOpts{})
	e.updateAddress("2.2.2.2", "client_two", nil)
	e.updateAddress("2.2.2.2", "", info)
	e.runtime("2.2.2.2")
	e.updateAddress("9.9.9.9", "", nil)
	e.rangeRuntime()

	c = r.add("TestStorage_Add_whois", "persistent_client")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{Name: "client_three", UID: 1, IDs: []string{"3.3.3.3", "4.4.4.0/24", "aa:aa:aa:aa:aa:aa"}}, "")
	e.setDHCP(nil, nil, map[string]string{"5.5.5.5": "aa:aa:aa:aa:aa:aa"})
	for _, addr := range []string{"3.3.3.3", "4.4.4.4", "5.5.5.5"} {
		// WHOIS is ignored for an IP or subnet match, not for a DHCP MAC.
		e.updateAddress(addr, "", info)
		e.runtime(addr)
	}
	// rDNS is still stored for a persistent client.
	e.updateAddress("3.3.3.3", "rdns-name", info)
	e.runtime("3.3.3.3")

	dhcpCase(t, r)

	c = r.add("TestClientsAddExisting", "simple")
	e = newEnv(t, c, envOpts{})
	e.add(testClient{
		Name: "client1",
		UID:  1,
		IDs:  []string{"1.1.1.1", "1:2:3::4", "2.2.2.0/24", "aa:aa:aa:aa:aa:aa"},
	}, "")
	e.updateAddress("1.1.1.1", "test", nil)
	e.runtime("1.1.1.1")

	// The Go test uses a real dhcpd static lease; only MACByIP matters here.
	c = r.add("TestClientsAddExisting", "complicated")
	e = newEnv(t, c, envOpts{})
	e.setDHCP(nil, nil, map[string]string{"1.2.3.4": "aa:aa:aa:aa:aa:aa"})
	e.add(testClient{Name: "client1", UID: 1, IDs: []string{"aa:aa:aa:aa:aa:aa"}}, "")
	e.add(testClient{Name: "client2", UID: 2, IDs: []string{"1.2.3.4"}}, "")
	e.add(testClient{Name: "client3", UID: 3, IDs: []string{"2.2.2.2"}}, "")
	e.find("1.2.3.4", "client2")
}

// lateARP always reports one neighbor.
type lateARP struct{}

func (lateARP) Refresh(context.Context) error { return nil }
func (lateARP) Neighbors() []*arp.Neighbor {
	return []*arp.Neighbor{{IP: netip.MustParseAddr("1.1.1.1"), Name: "client_one"}}
}

func dhcpCase(t *testing.T, r *goRecorder) {
	leases := []leaseIn{
		{IP: "2.2.2.2", Host: "two.dhcp", MAC: "22:22:22:22:22:22"},
		{IP: "3.3.3.3", Host: "three.dhcp", MAC: "33:33:33:33:33:33"},
	}
	// The real DHCP server answers HostByIP for its leases too.
	hosts := map[string]string{"1.1.1.1": "one.dhcp", "2.2.2.2": "two.dhcp", "3.3.3.3": "three.dhcp"}
	macs := map[string]string{"4.3.2.1": "aa:aa:aa:aa:aa:aa"}

	c := r.add("TestClientsDHCP", "priority_and_leases")
	e := newEnv(t, c, envOpts{runtimeDHCP: true, start: true})
	// As in the Go test, only 1.1.1.1 is answered by HostByIP.
	e.setDHCP(leases, map[string]string{"1.1.1.1": "one.dhcp"}, macs)
	e.reloadARP("", "1.1.1.1", "one.dhcp")
	e.runtime("1.1.1.1")
	e.reloadARP("", "192.0.2.1", "other.arp")
	e.runtime("1.1.1.1")
	e.setHosts(map[string][]string{"1.1.1.1": {"one.dhcp"}})
	e.runtime("1.1.1.1")
	e.setHosts(map[string][]string{})
	e.runtime("1.1.1.1")
	e.add(testClient{Name: "persistent.dhcp", UID: 1, IDs: []string{"AA:AA:AA:AA:AA:AA"}}, "")
	e.find("4.3.2.1", "persistent.dhcp")
	e.setDHCP(leases, map[string]string{}, macs)
	e.updateDHCP()
	e.runtime("1.1.1.1")
	e.runtime("2.2.2.2")
	e.runtime("3.3.3.3")
	e.rangeRuntime()

	c = r.add("TestClientsDHCP", "runtime_source_disabled")
	e = newEnv(t, c, envOpts{})
	e.setDHCP(leases, hosts, nil)
	e.updateDHCP()
	e.runtime("2.2.2.2")
	e.rangeRuntime()

	c = r.add("TestClientsDHCP", "lazy_lookup_adds_to_index")
	e = newEnv(t, c, envOpts{runtimeDHCP: true})
	e.setDHCP(leases, hosts, nil)
	e.rangeRuntime()
	e.runtime("2.2.2.2")
	e.rangeRuntime()
}

func upstreamCases(t *testing.T, r *goRecorder) {
	c := r.add("TestStorage_CustomUpstreamConfig", "all")
	e := newEnv(t, c, envOpts{})
	e.setDHCP(nil, nil, map[string]string{"192.0.2.2": "02:00:00:00:00:00"})
	e.commonUpstream(time.Second)
	first := testClient{
		Name:      "client_first",
		UID:       1,
		IDs:       []string{"192.0.2.1", "existing-client-id"},
		Upstreams: []string{"192.0.2.0"},
	}
	e.add(first, "")
	e.add(testClient{Name: "client_second", UID: 2, IDs: []string{"02:00:00:00:00:00"}, Upstreams: []string{"192.0.2.0"}}, "")
	e.add(testClient{Name: "no_upstreams", UID: 3, IDs: []string{"192.0.2.3"}}, "")
	e.add(testClient{Name: "comments_only", UID: 4, IDs: []string{"192.0.2.4"}, Upstreams: []string{"# c", ""}}, "")
	e.upstreamConf("existing-client-id", "")
	e.upstreamConf("", "192.0.2.1")
	e.upstreamConf("", "192.0.2.2")
	e.upstreamConf("non-existing-client-id", "")
	e.upstreamConf("", "192.0.2.255")
	e.upstreamConf("", "192.0.2.3")
	e.upstreamConf("", "192.0.2.4")
	e.commonUpstream(2 * time.Second)
	e.upstreamConf("existing-client-id", "192.0.2.1")
	e.upstreamConf("existing-client-id", "192.0.2.1")
	e.update("client_first", first, "")
	e.upstreamConf("existing-client-id", "")
	e.remove("client_first", true)
	e.upstreamConf("existing-client-id", "192.0.2.1")
}

type update struct {
	IP   string      `json:"ip"`
	Host string      `json:"host"`
	Info *whois.Info `json:"info"`
}

type addrCase struct {
	goTest, name                  string
	ip, host, rdnsErr, data       string
	whoisErr                      string
	useRDNS, usePrivate, useWHOIS bool
}

// runAddrProc processes one address and records the update and the stub calls.
// UpdateAddress is called for every processed address, which gives a
// deterministic point to wait for.
func runAddrProc(t *testing.T, r *goRecorder, tc addrCase) {
	c := r.add(tc.goTest, tc.name)
	updates := make(chan update, 1)
	rdnsCalls, dials := 0, []string{}
	p := client.NewDefaultAddrProc(&client.DefaultAddrProcConfig{
		BaseLogger: slogutil.NewDiscardLogger(),
		DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
			dials = append(dials, addr)
			sent := false

			return &fakenet.Conn{
				OnClose:       func() error { return nil },
				OnSetDeadline: func(time.Time) error { return nil },
				OnWrite:       func(b []byte) (int, error) { return len(b), nil },
				OnRead: func(b []byte) (int, error) {
					if tc.whoisErr != "" {
						return 0, errors.Error(tc.whoisErr)
					} else if sent {
						return 0, io.EOF
					}
					sent = true

					return copy(b, tc.data), io.EOF
				},
			}, nil
		},
		Exchanger: &aghtest.Exchanger{OnExchange: func(context.Context, netip.Addr) (string, time.Duration, error) {
			rdnsCalls++
			if tc.rdnsErr != "" {
				return tc.host, 0, errors.Error(tc.rdnsErr)
			}

			return tc.host, 0, nil
		}},
		PrivateSubnets: netutil.SubnetSetFunc(netutil.IsLocallyServed),
		AddressUpdater: &aghtest.AddressUpdater{OnUpdateAddress: func(
			_ context.Context,
			ip netip.Addr,
			host string,
			info *whois.Info,
		) {
			updates <- update{IP: ip.String(), Host: host, Info: info}
		}},
		UseRDNS:        tc.useRDNS,
		UsePrivateRDNS: tc.usePrivate,
		UseWHOIS:       tc.useWHOIS,
	})

	p.Process(context.Background(), netip.MustParseAddr(tc.ip))
	select {
	case got := <-updates:
		c.op("process", obj{
			"ip":               tc.ip,
			"use_rdns":         tc.useRDNS,
			"use_private_rdns": tc.usePrivate,
			"use_whois":        tc.useWHOIS,
			"rdns_host":        tc.host,
			"rdns_err":         tc.rdnsErr,
			"whois_data":       tc.data,
			"whois_err":        tc.whoisErr,
		}, obj{"update": got, "rdns_calls": rdnsCalls, "whois_dials": dials})
	case <-time.After(5 * time.Second):
		t.Fatalf("%s: no update", tc.name)
	}
	if err := p.Close(); err != nil {
		t.Fatal(err)
	}
}

func addrProcCases(t *testing.T, r *goRecorder) {
	const rdns = "TestDefaultAddrProc_Process_rDNS"
	const host = "client.example"
	for _, tc := range []addrCase{
		{name: "success", ip: "1.2.3.4", host: host},
		{name: "no_host", ip: "1.2.3.4"},
		{name: "localhost", ip: "127.0.0.1"},
		{name: "private_ignored", ip: "192.168.0.1"},
		{name: "private_processed", ip: "192.168.0.1", host: "private.example", usePrivate: true},
		{name: "localhost_private_enabled", ip: "127.0.0.1", host: host, usePrivate: true},
		{name: "rdns_error", ip: "1.2.3.4", rdnsErr: "rdns error"},
	} {
		tc.goTest, tc.useRDNS = rdns, true
		runAddrProc(t, r, tc)
	}

	const who = "TestDefaultAddrProc_Process_WHOIS"
	for _, tc := range []addrCase{
		{name: "success", ip: "1.2.3.4", data: "city: Brussels\n"},
		{name: "no_info", ip: "1.2.3.4"},
		{name: "whois_error", ip: "1.2.3.4", whoisErr: "whois error"},
		{name: "private_skipped", ip: "192.168.0.1", data: "city: Brussels\n"},
		{name: "loopback_skipped", ip: "127.0.0.1", data: "city: Brussels\n"},
	} {
		tc.goTest, tc.useWHOIS = who, true
		runAddrProc(t, r, tc)
	}

	c := r.add("TestEmptyAddrProc", "lifecycle")
	empty := client.EmptyAddrProc{}
	empty.Process(context.Background(), netip.MustParseAddr("1.2.3.4"))
	c.op("close", nil, obj{"err": errText(empty.Close())})
	c.op("close", nil, obj{"err": errText(empty.Close())})

	c = r.add("TestDefaultAddrProc_Close", "twice_then_process")
	p := client.NewDefaultAddrProc(&client.DefaultAddrProcConfig{
		BaseLogger: slogutil.NewDiscardLogger(),
	})
	c.op("close", nil, obj{"err": errText(p.Close())})
	c.op("close", nil, obj{"err": errText(p.Close())})
	p.Process(context.Background(), netip.MustParseAddr("1.2.3.4"))
	c.op("process_after_close", nil, nil)
}

func whoisCases(t *testing.T, r *goRecorder) {
	const goTest = "whois.TestDefault_Process"
	for _, tc := range []struct{ name, data, ip string }{
		{name: "empty"},
		{name: "comments", data: "%\n#"},
		{name: "no_colon", data: "city"},
		{name: "no_value", data: "city:"},
		{name: "city", data: "city: Nonreal"},
		{name: "country", data: "country: Imagiland"},
		{name: "orgname", data: "orgname: FakeOrgLLC"},
		{name: "orgname_hyphen", data: "org-name: FakeOrgLLC"},
		{name: "orgname_descr", data: "descr: FakeOrgLLC"},
		{name: "orgname_netname", data: "netname: FakeOrgLLC"},
		{name: "full", data: "OrgName: FakeOrgLLC\nCity: Nonreal\nCountry: Imagiland"},
		{name: "whois", data: "whois: whois.example.net"},
		{name: "referralserver", data: "referralserver: whois://whois.example.net"},
		{name: "other", data: "other: value"},
		{name: "long_value", data: "city: " + strings.Repeat("c", 300)},
		{name: "long_utf8_value", data: "city: " + strings.Repeat("é", 200)},
		{name: "read_limit", data: "city: a\n" + strings.Repeat("#", 1100) + "\ncountry: b"},
		{name: "special_purpose", data: "city: a", ip: "192.168.0.1"},
	} {
		if tc.ip == "" {
			tc.ip = "1.2.3.4"
		}
		c := r.add(goTest, tc.name)
		dials := []string{}
		w := whois.New(&whois.Config{
			Logger:  slogutil.NewDiscardLogger(),
			Timeout: 5 * time.Second,
			DialContext: func(_ context.Context, _, addr string) (net.Conn, error) {
				dials = append(dials, addr)
				rd := strings.NewReader(tc.data)
				// Every server answers with the same data, so a redirect loops.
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
		for range 2 {
			dials = []string{}
			info, changed := w.Process(context.Background(), netip.MustParseAddr(tc.ip))
			c.op("whois_process", obj{"ip": tc.ip, "data": tc.data}, obj{
				"info": info, "changed": changed, "dials": dials,
			})
		}
	}
}

func parseCases(r *goRecorder) {
	for i, id := range []string{
		"clientid", "192.0.2.1", "192.0.2.0/24", "02:00:00:00:00:00", "!@#$%^&*()_+",
		"", "KID", "a.b", "00:11:22:33:44:55:66:77", "fe80::1%eth0", "::ffff:1.2.3.4",
		"192.0.2.1/24", "192.0.2.0/33", "1.2.3", "02000000000000", "0200.0000.0000",
	} {
		parseIDCase(r.add("BenchmarkFindParams_Set", fmt.Sprintf("id_%d", i)), id)
	}
}

func TestClientGoTestsOracle(t *testing.T) {
	r := &goRecorder{}
	storageCases(t, r)
	runtimeCases(t, r)
	upstreamCases(t, r)
	addrProcCases(t, r)
	whoisCases(t, r)
	parseCases(r)

	b := &strings.Builder{}
	enc := json.NewEncoder(b)
	enc.SetEscapeHTML(false)
	for _, c := range r.cases {
		if err := enc.Encode(c); err != nil {
			t.Fatal(err)
		}
	}

	const path = "gotests.golden.jsonl"
	if os.Getenv("ORACLE_REGEN") != "" {
		if err := os.WriteFile(path, []byte(b.String()), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	got, wantLines := strings.Split(b.String(), "\n"), strings.Split(string(want), "\n")
	for i := range max(len(got), len(wantLines)) {
		if i >= len(got) || i >= len(wantLines) || got[i] != wantLines[i] {
			t.Fatalf("line %d differs from %s", i+1, path)
		}
	}
	t.Logf("%d cases", len(r.cases))
}
