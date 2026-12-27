package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
	"github.com/insomniacslk/dhcp/dhcpv4"
	"github.com/insomniacslk/dhcp/dhcpv6"
	"github.com/insomniacslk/dhcp/iana"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/legacy.golden.json")

func TestMain(m *testing.M) {
	code := m.Run()
	if err := legacy.close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		code = 1
	}
	os.Exit(code)
}

// The request and answer types mirror legacy/harness.go.overlay.
type lConfig struct {
	GatewayIP     string   `json:"gateway_ip,omitempty"`
	SubnetMask    string   `json:"subnet_mask,omitempty"`
	RangeStart    string   `json:"range_start,omitempty"`
	RangeEnd      string   `json:"range_end,omitempty"`
	RangeStart6   string   `json:"range_start_v6,omitempty"`
	LeaseDuration uint32   `json:"lease_duration,omitempty"`
	Options       []string `json:"options,omitempty"`
}

type lStep struct {
	Op      string `json:"op"`
	Packet  []byte `json:"packet,omitempty"`
	Peer    string `json:"peer,omitempty"`
	Seconds int    `json:"seconds,omitempty"`
	Method  string `json:"method,omitempty"`
	Path    string `json:"path,omitempty"`
	Body    string `json:"body,omitempty"`
	IP      string `json:"ip,omitempty"`
	Host    string `json:"host,omitempty"`
}

type lRequest struct {
	Op     string  `json:"op"`
	Config lConfig `json:"config"`
	File   []byte  `json:"file,omitempty"`
	Steps  []lStep `json:"steps"`
}

type lResult struct {
	Outcome string `json:"outcome,omitempty"`
	Writes  []struct {
		Conn    string `json:"conn"`
		Dest    string `json:"dest"`
		Payload []byte `json:"payload"`
	} `json:"writes,omitempty"`
	Errors []string `json:"errors,omitempty"`
	HTTP   *struct {
		Status int    `json:"status"`
		Body   string `json:"body"`
	} `json:"http,omitempty"`
	Lookup *struct {
		Host string `json:"host"`
		IP   string `json:"ip"`
		MAC  string `json:"mac"`
	} `json:"lookup,omitempty"`
	Leases []json.RawMessage `json:"leases,omitempty"`
	Notify []int             `json:"notify,omitempty"`
	File   *string           `json:"file"`
}

// readableWrite is a decoded reply, so that golden differences can be reviewed.
type readableWrite struct {
	Conn    string   `json:"conn"`
	Dest    string   `json:"dest"`
	Ether   string   `json:"ether,omitempty"`
	Header  string   `json:"header"`
	Options []string `json:"options"`
}

type readableResult struct {
	lResult
	Writes []readableWrite `json:"writes,omitempty"`
}

// readable decodes the replies of res.
func readable(t *testing.T, res lResult) (r readableResult) {
	t.Helper()

	r.lResult = res
	for _, w := range res.Writes {
		rw := readableWrite{Conn: w.Conn, Dest: w.Dest}
		payload := w.Payload
		if w.Conn == "raw" {
			pkt := gopacket.NewPacket(payload, layers.LayerTypeEthernet, gopacket.Default)
			eth := pkt.Layer(layers.LayerTypeEthernet).(*layers.Ethernet)
			ip := pkt.Layer(layers.LayerTypeIPv4).(*layers.IPv4)
			udp := pkt.Layer(layers.LayerTypeUDP).(*layers.UDP)
			rw.Ether = fmt.Sprintf(
				"%s>%s %s:%d>%s:%d ttl=%d",
				eth.SrcMAC, eth.DstMAC, ip.SrcIP, udp.SrcPort, ip.DstIP, udp.DstPort, ip.TTL,
			)
			payload = udp.Payload
		}
		if strings.HasPrefix(w.Dest, "[") {
			m, err := dhcpv6.MessageFromBytes(payload)
			require.NoError(t, err)
			rw.Header = fmt.Sprintf("%s xid=%s", m.MessageType, m.TransactionID)
			for _, o := range m.Options.Options {
				rw.Options = append(rw.Options, fmt.Sprintf("%d:%x", o.Code(), o.ToBytes()))
			}
		} else {
			rw.Header, rw.Options = readable4(t, payload)
		}
		r.Writes = append(r.Writes, rw)
	}

	return r
}

// readable4 keeps the wire order of the options.
func readable4(t *testing.T, p []byte) (header string, opts []string) {
	t.Helper()

	m, err := dhcpv4.FromBytes(p)
	require.NoError(t, err)
	header = fmt.Sprintf(
		"%s xid=%s flags=%#04x ciaddr=%s yiaddr=%s siaddr=%s giaddr=%s chaddr=%s sname=%q file=%q",
		m.OpCode, m.TransactionID, m.Flags, m.ClientIPAddr, m.YourIPAddr, m.ServerIPAddr,
		m.GatewayIPAddr, m.ClientHWAddr, m.ServerHostName, m.BootFileName,
	)
	for i := 240; i < len(p) && p[i] != 255; {
		if p[i] == 0 {
			i++

			continue
		}
		n := int(p[i+1])
		opts = append(opts, fmt.Sprintf("%d:%s", p[i], hex.EncodeToString(p[i+2:i+2+n])))
		i += 2 + n
	}

	return header, opts
}

// v4 packet construction.

func mac(n byte) net.HardwareAddr { return net.HardwareAddr{2, 0, 0, 0, 0, n} }

type p4 struct {
	typ       dhcpv4.MessageType
	n         byte
	ciaddr    string
	requested string
	server    string
	host      string
	giaddr    string
	params    []uint8
	clientID  []byte
	broadcast bool
	hw        net.HardwareAddr
}

func (p p4) step() lStep {
	hw := p.hw
	if hw == nil {
		hw = mac(p.n)
	}
	m, err := dhcpv4.New(dhcpv4.WithHwAddr(hw), dhcpv4.WithMessageType(p.typ))
	if err != nil {
		panic(err)
	}
	m.TransactionID = dhcpv4.TransactionID{0, 0, 0, p.n}
	if p.ciaddr != "" {
		m.ClientIPAddr = net.ParseIP(p.ciaddr).To4()
	}
	if p.giaddr != "" {
		m.GatewayIPAddr = net.ParseIP(p.giaddr).To4()
	}
	if p.requested != "" {
		m.UpdateOption(dhcpv4.OptRequestedIPAddress(net.ParseIP(p.requested)))
	}
	if p.server != "" {
		m.UpdateOption(dhcpv4.OptServerIdentifier(net.ParseIP(p.server)))
	}
	if p.host != "" {
		m.UpdateOption(dhcpv4.OptHostName(p.host))
	}
	if p.params != nil {
		m.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionParameterRequestList, p.params))
	}
	if p.clientID != nil {
		m.UpdateOption(dhcpv4.OptGeneric(dhcpv4.OptionClientIdentifier, p.clientID))
	}
	if p.broadcast {
		m.SetBroadcast()
	}

	return lStep{Op: "v4", Packet: m.ToBytes()}
}

func discover(n byte) lStep { return p4{typ: dhcpv4.MessageTypeDiscover, n: n}.step() }

func selecting(n byte, ip string) lStep {
	return p4{typ: dhcpv4.MessageTypeRequest, n: n, requested: ip, server: "192.0.2.2"}.step()
}

// v6 packet construction.

var serverDUID = &dhcpv6.DUIDLLT{
	HWType:        iana.HWTypeEthernet,
	LinkLayerAddr: net.HardwareAddr{0x00, 0x00, 0x5e, 0x00, 0x53, 0xff},
}

type p6 struct {
	typ      dhcpv6.MessageType
	n        byte
	ip       string
	server   bool
	rapid    bool
	noClient bool
	dns      bool
	fqdn     bool
}

func (p p6) step() lStep {
	m := &dhcpv6.Message{MessageType: p.typ, TransactionID: dhcpv6.TransactionID{0, 0, p.n}}
	if !p.noClient {
		m.AddOption(dhcpv6.OptClientID(&dhcpv6.DUIDLL{HWType: iana.HWTypeEthernet, LinkLayerAddr: mac(p.n)}))
	}
	if p.server {
		m.AddOption(dhcpv6.OptServerID(serverDUID))
	}
	if p.ip != "" {
		ia := &dhcpv6.OptIANA{IaId: [4]byte{0, 0, 0, p.n}}
		ia.Options.Add(&dhcpv6.OptIAAddress{IPv6Addr: net.ParseIP(p.ip)})
		m.AddOption(ia)
	}
	if p.rapid {
		m.AddOption(&dhcpv6.OptionGeneric{OptionCode: dhcpv6.OptionRapidCommit})
	}
	if p.dns {
		m.AddOption(dhcpv6.OptRequestedOption(dhcpv6.OptionDNSRecursiveNameServer))
	}
	if p.fqdn {
		m.AddOption(&dhcpv6.OptionGeneric{OptionCode: dhcpv6.OptionFQDN, OptionData: []byte{0, 1, 'h', 0}})
	}

	return lStep{Op: "v6", Packet: m.ToBytes()}
}

func httpStep(path, body string) lStep {
	return lStep{Op: "http", Method: "POST", Path: "/control/dhcp/" + path, Body: body}
}

func advance(seconds int) lStep { return lStep{Op: "advance", Seconds: seconds} }

func lookup(ip, host string) lStep { return lStep{Op: "lookup", IP: ip, Host: host} }

var restart = lStep{Op: "restart"}

func stored(leases ...string) []byte {
	return []byte(`{"version":1,"leases":[` + strings.Join(leases, ",") + `]}`)
}

func storedLease(ip, host string, n byte, expires string) string {
	static := expires == ""

	return fmt.Sprintf(
		`{"ip":%q,"hostname":%q,"mac":%q,"static":%t,"expires":%q}`,
		ip, host, mac(n), static, expires,
	)
}

const (
	active  = "2030-01-01T00:00:00Z"
	expired = "1999-12-31T00:00:00Z"
)

// legacyCases are the scenarios of the shipped server.  The virtual clock
// starts at 2000-01-01T00:00:00Z.
func legacyCases() (cases map[string]lRequest) {
	v4 := lConfig{
		GatewayIP:  "192.0.2.1",
		SubnetMask: "255.255.255.0",
		RangeStart: "192.0.2.100",
		RangeEnd:   "192.0.2.200",
	}
	small := v4
	small.RangeEnd = "192.0.2.101"
	custom := v4
	custom.Options = []string{
		"6 ips 192.0.2.53,192.0.2.54",
		"15 text example.test",
		"3 del",
		"26 u16 1400",
		"43 hex 0102",
		"19 bool true",
		"23 u8 42",
		"35 dur 1m",
		"28 ip 192.0.2.255",
		"bad option",
	}
	v6 := v4
	v6.RangeStart6 = "2001:db8::100"
	v6one := v4
	v6one.RangeStart6 = "2001:db8::ff"

	params := []uint8{1, 3, 6, 12, 15, 19, 26, 28, 33, 43, 51, 121}
	full := p4{typ: dhcpv4.MessageTypeDiscover, n: 1, host: "My Host_1", params: params, clientID: []byte{1, 2, 0, 0, 0, 0, 1}}
	fullReq := full
	fullReq.typ, fullReq.requested, fullReq.server = dhcpv4.MessageTypeRequest, "192.0.2.100", "192.0.2.2"

	v4Stored := stored(
		storedLease("192.0.2.120", "dyn", 1, active),
		storedLease("192.0.2.10", "stat", 2, ""),
	)
	req4 := func(n byte, ciaddr, requested, giaddr string) lStep {
		return p4{typ: dhcpv4.MessageTypeRequest, n: n, ciaddr: ciaddr, requested: requested, giaddr: giaddr, params: params}.step()
	}
	release := func(n byte, ciaddr string) lStep {
		return p4{typ: dhcpv4.MessageTypeRelease, n: n, ciaddr: ciaddr, server: "192.0.2.2"}.step()
	}
	decline := func(n byte, ip string) lStep {
		return p4{typ: dhcpv4.MessageTypeDecline, n: n, requested: ip, server: "192.0.2.2"}.step()
	}

	cases = map[string]lRequest{
		"v4_new_client_unicast": {Config: v4, Steps: []lStep{
			full.step(), lookup("192.0.2.100", "my-host-1"), fullReq.step(), lookup("192.0.2.100", "my-host-1"),
		}},
		"v4_new_client_broadcast": {Config: v4, Steps: []lStep{
			p4{typ: dhcpv4.MessageTypeDiscover, n: 1, broadcast: true}.step(),
			p4{typ: dhcpv4.MessageTypeRequest, n: 1, requested: "192.0.2.100", server: "192.0.2.2", broadcast: true}.step(),
		}},
		"v4_explicit_options": {Config: custom, Steps: []lStep{full.step(), fullReq.step(), discover(2)}},
		"v4_selecting_rejections": {Config: v4, Steps: []lStep{
			discover(1),
			selecting(1, "192.0.2.150"),
			selecting(9, "192.0.2.100"),
			p4{typ: dhcpv4.MessageTypeRequest, n: 1, requested: "192.0.2.100", server: "192.0.2.77"}.step(),
			p4{typ: dhcpv4.MessageTypeRequest, n: 1, ciaddr: "192.0.2.100", requested: "192.0.2.100", server: "192.0.2.2"}.step(),
		}},
		"v4_init_reboot": {Config: v4, File: v4Stored, Steps: []lStep{
			req4(1, "", "192.0.2.120", ""),
			req4(2, "", "192.0.2.10", ""),
			req4(1, "", "192.0.2.121", ""),
			req4(1, "", "198.51.100.5", ""),
			req4(9, "", "192.0.2.130", ""),
			req4(1, "192.0.2.120", "192.0.2.120", ""),
		}},
		"v4_renew_rebind_relay": {Config: v4, File: v4Stored, Steps: []lStep{
			req4(1, "192.0.2.120", "", ""),
			req4(2, "192.0.2.10", "", ""),
			req4(1, "192.0.2.121", "", ""),
			req4(9, "192.0.2.130", "", ""),
			req4(1, "", "", ""),
			req4(1, "192.0.2.120", "", "192.0.2.254"),
			req4(1, "", "192.0.2.121", "192.0.2.254"),
		}},
		"v4_release": {Config: v4, File: v4Stored, Steps: []lStep{
			release(9, "192.0.2.120"),
			release(1, "192.0.2.121"),
			release(2, "192.0.2.10"),
			release(1, "192.0.2.120"),
			restart,
			{Op: "leases"},
		}},
		"v4_decline": {Config: v4, File: v4Stored, Steps: []lStep{
			decline(9, "192.0.2.120"),
			decline(1, "192.0.2.120"),
			lookup("192.0.2.120", "dyn"),
			{Op: "leases"},
			restart,
			discover(9),
		}},
		"v4_ignored_packets": {Config: v4, Steps: []lStep{
			p4{typ: dhcpv4.MessageTypeInform, n: 1}.step(),
			p4{typ: dhcpv4.MessageTypeOffer, n: 1}.step(),
			p4{typ: dhcpv4.MessageTypeDiscover, n: 1, hw: net.HardwareAddr{2}}.step(),
			{Op: "v4", Packet: []byte{1, 2, 3}},
		}},
		"v4_exhaustion_and_reclaim": {Config: small, Steps: []lStep{
			discover(1), selecting(1, "192.0.2.100"),
			discover(2), selecting(2, "192.0.2.101"),
			discover(3),
			advance(86401),
			{Op: "leases"},
			discover(3), selecting(3, "192.0.2.100"),
		}},
		"v4_unrequested_offer_not_persisted": {Config: v4, Steps: []lStep{
			discover(1), restart, discover(2),
		}},
		"v4_hostname_conflict": {Config: v4, File: v4Stored, Steps: []lStep{
			p4{typ: dhcpv4.MessageTypeDiscover, n: 3, host: "stat"}.step(),
			p4{typ: dhcpv4.MessageTypeRequest, n: 3, requested: "192.0.2.101", server: "192.0.2.2", host: "stat"}.step(),
			p4{typ: dhcpv4.MessageTypeRequest, n: 1, ciaddr: "192.0.2.120", host: "STAT"}.step(),
			p4{typ: dhcpv4.MessageTypeRequest, n: 1, ciaddr: "192.0.2.120", host: "Renamed!"}.step(),
		}},
		"v4_http_static_lifecycle": {Config: v4, Steps: []lStep{
			discover(1), selecting(1, "192.0.2.100"),
			httpStep("add_static_lease", `{"mac":"02:00:00:00:00:02","ip":"192.0.2.10","hostname":"stat"}`),
			discover(2), selecting(2, "192.0.2.10"),
			httpStep("update_static_lease", `{"mac":"02:00:00:00:00:02","ip":"192.0.2.11","hostname":"moved"}`),
			discover(2),
			restart,
			{Op: "leases"},
			httpStep("remove_static_lease", `{"mac":"02:00:00:00:00:02","ip":"192.0.2.11","hostname":"moved"}`),
			httpStep("add_static_lease", `{"mac":"02:00:00:00:00:03","ip":"192.0.2.12","hostname":"other"}`),
			httpStep("reset_leases", ""),
			{Op: "leases"},
			httpStep("add_static_lease", `{"mac":"02:00:00:00:00:03","ip":"192.0.2.12","hostname":"other"}`),
			httpStep("reset", ""),
			discover(3),
			restart,
			{Op: "leases"},
		}},
		"v4_db_invalid_rows": {Config: v4, File: stored(
			`{"ip":"192.0.2.100","hostname":"badmac","mac":"x","static":true,"expires":""}`,
			`{"ip":"192.0.2.101","hostname":"badtime","mac":"02:00:00:00:00:01","static":false,"expires":"x"}`,
			storedLease("192.0.2.250", "outside", 2, active),
			storedLease("192.0.2.102", "same", 3, active),
			storedLease("192.0.2.103", "same", 4, active),
			storedLease("192.0.2.104", "old", 5, expired),
		), Steps: []lStep{
			{Op: "leases"},
			httpStep("add_static_lease", `{"mac":"02:00:00:00:00:06","ip":"192.0.2.20","hostname":"new"}`),
		}},
		"v6_without_leases": {Config: v6, Steps: []lStep{
			p6{typ: dhcpv6.MessageTypeRequest, n: 1, ip: "2001:db8::100", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeConfirm, n: 1, ip: "2001:db8::100"}.step(),
			p6{typ: dhcpv6.MessageTypeRenew, n: 1, ip: "2001:db8::100", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeRebind, n: 1, ip: "2001:db8::100"}.step(),
			p6{typ: dhcpv6.MessageTypeInformationRequest, n: 1, dns: true}.step(),
			p6{typ: dhcpv6.MessageTypeRelease, n: 1, ip: "2001:db8::100", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeDecline, n: 1, ip: "2001:db8::100", server: true}.step(),
		}},
		"v6_solicit_request": {Config: v6, Steps: []lStep{
			p6{typ: dhcpv6.MessageTypeSolicit, n: 1, ip: "2001:db8::1ff", dns: true, fqdn: true}.step(),
			p6{typ: dhcpv6.MessageTypeRequest, n: 1, ip: "2001:db8::100", server: true, dns: true}.step(),
			p6{typ: dhcpv6.MessageTypeSolicit, n: 2, rapid: true}.step(),
			lookup("2001:db8::100", ""),
			restart,
			{Op: "leases"},
		}},
		"v6_bound_transitions": {Config: v6, File: stored(
			storedLease("2001:db8::100", "dyn6", 1, active),
			storedLease("2001:db8::5", "stat6", 2, ""),
		), Steps: []lStep{
			p6{typ: dhcpv6.MessageTypeSolicit, n: 1}.step(),
			p6{typ: dhcpv6.MessageTypeConfirm, n: 1, ip: "2001:db8::100"}.step(),
			p6{typ: dhcpv6.MessageTypeRequest, n: 1, ip: "2001:db8::100", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeRenew, n: 2, ip: "2001:db8::5", server: true}.step(),
			advance(60),
			p6{typ: dhcpv6.MessageTypeRebind, n: 1, ip: "2001:db8::100"}.step(),
			p6{typ: dhcpv6.MessageTypeRequest, n: 1, ip: "2001:db8::101", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeRenew, n: 1, server: true}.step(),
			p6{typ: dhcpv6.MessageTypeInformationRequest, n: 1}.step(),
			p6{typ: dhcpv6.MessageTypeRelease, n: 1, ip: "2001:db8::100", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeDecline, n: 1, ip: "2001:db8::100", server: true}.step(),
			{Op: "leases"},
		}},
		"v6_rejections": {Config: v6, Steps: []lStep{
			p6{typ: dhcpv6.MessageTypeSolicit, n: 1, noClient: true}.step(),
			p6{typ: dhcpv6.MessageTypeSolicit, n: 1, server: true}.step(),
			p6{typ: dhcpv6.MessageTypeRequest, n: 1}.step(),
			p6{typ: dhcpv6.MessageTypeReply, n: 1}.step(),
			{Op: "v6", Packet: []byte{1}},
		}},
		"v6_exhaustion_and_reclaim": {Config: v6one, Steps: []lStep{
			p6{typ: dhcpv6.MessageTypeSolicit, n: 1}.step(),
			p6{typ: dhcpv6.MessageTypeRequest, n: 1, ip: "2001:db8::ff", server: true}.step(),
			p6{typ: dhcpv6.MessageTypeSolicit, n: 2}.step(),
			advance(86401),
			p6{typ: dhcpv6.MessageTypeSolicit, n: 2}.step(),
			{Op: "leases"},
		}},
		"v6_http_static_lifecycle": {Config: v6, Steps: []lStep{
			httpStep("add_static_lease", `{"mac":"02:00:00:00:00:01","ip":"2001:db8::5","hostname":"six"}`),
			p6{typ: dhcpv6.MessageTypeSolicit, n: 1}.step(),
			httpStep("update_static_lease", `{"mac":"02:00:00:00:00:01","ip":"2001:db8::6","hostname":"six"}`),
			httpStep("remove_static_lease", `{"mac":"02:00:00:00:00:01","ip":"2001:db8::6","hostname":"six"}`),
			p6{typ: dhcpv6.MessageTypeSolicit, n: 2}.step(),
			httpStep("reset_leases", ""),
			{Op: "leases"},
		}},
	}
	for name, c := range cases {
		c.Op = "legacy"
		cases[name] = c
	}

	return cases
}

func runLegacy(t *testing.T, req lRequest) (results []lResult) {
	t.Helper()

	var in, out strings.Builder
	require.NoError(t, json.NewEncoder(&in).Encode(req))
	require.NoError(t, run(t.Context(), strings.NewReader(in.String()), &out))

	var res wireAnswer
	require.NoError(t, json.Unmarshal([]byte(out.String()), &res))
	require.Empty(t, res.Err)
	require.NoError(t, json.Unmarshal(res.OK, &results))
	require.Len(t, results, len(req.Steps))

	return results
}

func TestLegacyOracle(t *testing.T) {
	const golden = "testdata/legacy.golden.json"

	got := map[string][]readableResult{}
	for name, req := range legacyCases() {
		for _, res := range runLegacy(t, req) {
			got[name] = append(got[name], readable(t, res))
		}
	}

	data, err := json.MarshalIndent(got, "", " ")
	require.NoError(t, err)
	data = append(data, '\n')

	if *updateGolden {
		require.NoError(t, os.WriteFile(golden, data, 0o644))
	}

	want, err := os.ReadFile(golden)
	require.NoError(t, err)
	assert.Equal(t, string(want), string(data))
}

func TestGoDHCPv4FrameHelperOversizeLengths(t *testing.T) {
	res := runLegacy(t, lRequest{
		Op: "legacy",
		Config: lConfig{
			GatewayIP:  "192.0.2.1",
			SubnetMask: "255.255.255.0",
			RangeStart: "192.0.2.100",
			RangeEnd:   "192.0.2.200",
		},
		Steps: []lStep{{Op: "frame_oversize", Packet: make([]byte, 65_508)}},
	})
	require.Len(t, res, 1)
	assert.Equal(t, "ok", res[0].Outcome)
	require.Len(t, res[0].Writes, 1)
	frame := res[0].Writes[0].Payload
	assert.Len(t, frame, 65_550)
	assert.Zero(t, binary.BigEndian.Uint16(frame[16:18]), "IPv4 total length wraps at 65536")
	assert.Equal(t, uint16(65_516), binary.BigEndian.Uint16(frame[38:40]))
}

// TestLegacyOracleBehaviors states, independently of the golden file, the
// behaviors that a port is most likely to get wrong.
func TestLegacyOracleBehaviors(t *testing.T) {
	cases := legacyCases()
	yiaddr := func(t *testing.T, res lResult) (typ dhcpv4.MessageType, ip netip.Addr) {
		t.Helper()
		require.NotEmpty(t, res.Writes)
		m, err := dhcpv4.FromBytes(res.Writes[len(res.Writes)-1].Payload)
		require.NoError(t, err)
		ip, _ = netip.AddrFromSlice(m.YourIPAddr.To4())

		return m.MessageType(), ip
	}

	t.Run("decline_acks_new_lease", func(t *testing.T) {
		res := runLegacy(t, cases["v4_decline"])
		typ, ip := yiaddr(t, res[1])
		assert.Equal(t, dhcpv4.MessageTypeAck, typ)
		// Not .100: the static lease outside the range marks offset zero.
		assert.Equal(t, netip.MustParseAddr("192.0.2.101"), ip)
		// The store notification precedes the change, so the file is stale.
		require.NotNil(t, res[1].File)
		assert.Contains(t, *res[1].File, "192.0.2.120")
	})

	options := func(t *testing.T, res lResult) (o dhcpv4.Options) {
		t.Helper()
		require.NotEmpty(t, res.Writes)
		m, err := dhcpv4.FromBytes(res.Writes[len(res.Writes)-1].Payload)
		require.NoError(t, err)

		return m.Options
	}

	t.Run("implicit_options_and_client_id", func(t *testing.T) {
		o := options(t, runLegacy(t, cases["v4_new_client_unicast"])[0])
		assert.Equal(t, []byte{192, 0, 2, 1}, o[3])
		assert.Equal(t, []byte{192, 0, 2, 2}, o[6])
		assert.Equal(t, []byte{255, 255, 255, 0}, o[1])
		assert.Equal(t, []byte{1, 2, 0, 0, 0, 0, 1}, o[61])
	})

	t.Run("explicit_options_and_deletion", func(t *testing.T) {
		o := options(t, runLegacy(t, cases["v4_explicit_options"])[0])
		assert.NotContains(t, o, uint8(3))
		assert.Equal(t, []byte{192, 0, 2, 53, 192, 0, 2, 54}, o[6])
		assert.Equal(t, []byte{0x05, 0x78}, o[26])
		assert.Equal(t, []byte("example.test"), o[15])
		assert.Equal(t, []byte{0x01, 0x02}, o[43])
		assert.Equal(t, []byte{1}, o[19])
		assert.Equal(t, []byte{42}, o[23])
		assert.Equal(t, []byte{0, 0, 0, 60}, o[35])
		assert.Equal(t, []byte{192, 0, 2, 255}, o[28])
	})

	t.Run("all_implicit_options", func(t *testing.T) {
		codes := []uint8{1, 3, 6, 19, 20, 22, 23, 24, 25, 27, 28, 29, 30, 31, 32, 34, 35, 36, 37, 38, 39}
		res := runLegacy(t, lRequest{
			Op: "legacy",
			Config: lConfig{
				GatewayIP:  "192.0.2.1",
				SubnetMask: "255.255.255.0",
				RangeStart: "192.0.2.100",
				RangeEnd:   "192.0.2.200",
			},
			Steps: []lStep{{Op: "v4", Packet: p4{typ: dhcpv4.MessageTypeDiscover, n: 1, params: codes}.step().Packet}},
		})
		require.Len(t, res, 1)
		require.NotEmpty(t, res[0].Writes)
		msg, err := dhcpv4.FromBytes(res[0].Writes[len(res[0].Writes)-1].Payload)
		require.NoError(t, err)

		want := map[uint8][]byte{
			1:  {255, 255, 255, 0},
			3:  {192, 0, 2, 1},
			6:  {192, 0, 2, 2},
			19: {0},
			20: {0},
			22: {2, 64},
			23: {64},
			24: {0, 0, 2, 88},
			25: {0, 68, 1, 40, 1, 252, 3, 238, 5, 212, 7, 210, 17, 0, 31, 230, 69, 250},
			27: {0},
			28: {255, 255, 255, 255},
			29: {0},
			30: {0},
			31: {1},
			32: {224, 0, 0, 2},
			34: {0},
			35: {0, 0, 0, 60},
			36: {0},
			37: {0, 0, 0, 60},
			38: {0, 0, 28, 32},
			39: {1},
		}
		for code, data := range want {
			assert.Equalf(t, data, msg.Options[code], "option %d", code)
		}
	})

	t.Run("repeated_option_priority", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			options []string
			want    []byte
		}{
			{
				name:    "last_delete_wins",
				options: []string{"3 ip 192.0.2.9", "3 del"},
			},
			{
				name:    "last_value_wins",
				options: []string{"3 del", "3 ip 192.0.2.9"},
				want:    []byte{192, 0, 2, 9},
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := runLegacy(t, lRequest{
					Op: "legacy",
					Config: lConfig{
						GatewayIP:  "192.0.2.1",
						SubnetMask: "255.255.255.0",
						RangeStart: "192.0.2.100",
						RangeEnd:   "192.0.2.200",
						Options:    tc.options,
					},
					Steps: []lStep{p4{typ: dhcpv4.MessageTypeDiscover, n: 1, params: []uint8{3}}.step()},
				})
				o := options(t, res[0])
				if tc.want == nil {
					assert.NotContains(t, o, uint8(3))
				} else {
					assert.Equal(t, tc.want, o[3])
				}
			})
		}
	})

	t.Run("hostname_dot_and_hyphen_normalization", func(t *testing.T) {
		const hostname = "MY--Printer.Example"
		res := runLegacy(t, lRequest{
			Op: "legacy",
			Config: lConfig{
				GatewayIP:  "192.0.2.1",
				SubnetMask: "255.255.255.0",
				RangeStart: "192.0.2.100",
				RangeEnd:   "192.0.2.200",
			},
			Steps: []lStep{
				p4{typ: dhcpv4.MessageTypeDiscover, n: 1}.step(),
				p4{
					typ:       dhcpv4.MessageTypeRequest,
					n:         1,
					requested: "192.0.2.100",
					server:    "192.0.2.2",
					host:      hostname,
				}.step(),
			},
		})
		require.Len(t, res, 2)
		assert.Equal(t, []byte("my-printer.example"), options(t, res[1])[12])
	})

	t.Run("dynamic_lease_explicit_options", func(t *testing.T) {
		res := runLegacy(t, lRequest{
			Op: "legacy",
			Config: lConfig{
				GatewayIP:  "192.0.2.1",
				SubnetMask: "255.255.255.0",
				RangeStart: "192.0.2.100",
				RangeEnd:   "192.0.2.200",
				Options:    []string{"81 hex 303132", "82 ip 1.2.3.4"},
			},
			Steps: []lStep{p4{
				typ:    dhcpv4.MessageTypeDiscover,
				n:      1,
				params: []uint8{81, 82},
			}.step()},
		})
		o := options(t, res[0])
		assert.Equal(t, []byte("012"), o[81])
		assert.Equal(t, []byte{1, 2, 3, 4}, o[82])
	})

	t.Run("destinations", func(t *testing.T) {
		dests := func(res lResult) (d []string) {
			for _, w := range res.Writes {
				d = append(d, w.Conn+" "+w.Dest)
			}

			return d
		}
		unicast := dests(runLegacy(t, cases["v4_new_client_unicast"])[0])
		require.NotEmpty(t, unicast)
		assert.Equal(t, "raw 02:00:00:00:00:01", unicast[0])
		res := runLegacy(t, cases["v4_renew_rebind_relay"])
		assert.Equal(t, []string{"udp 192.0.2.120:68"}, dests(res[0]))
		assert.Equal(t, []string{"udp 192.0.2.254:67"}, dests(res[5]))
	})

	t.Run("release_is_persisted", func(t *testing.T) {
		res := runLegacy(t, cases["v4_release"])
		require.NotNil(t, res[3].File)
		assert.NotContains(t, *res[3].File, "192.0.2.120")
		assert.Contains(t, *res[3].File, "192.0.2.10")
	})

	t.Run("release_frees_dynamic_ip", func(t *testing.T) {
		res := runLegacy(t, lRequest{
			Op:     "legacy",
			Config: cases["v4_release"].Config,
			File:   stored(storedLease("192.0.2.120", "dyn", 1, active)),
			Steps: []lStep{
				p4{typ: dhcpv4.MessageTypeRelease, n: 1, ciaddr: "192.0.2.120", server: "192.0.2.2"}.step(),
				discover(1),
			},
		})
		require.Len(t, res, 2)
		typ, _ := yiaddr(t, res[0])
		assert.Equal(t, dhcpv4.MessageTypeAck, typ)
		typ, ip := yiaddr(t, res[1])
		assert.Equal(t, dhcpv4.MessageTypeOffer, typ)
		assert.Equal(t, netip.MustParseAddr("192.0.2.100"), ip)
	})

	t.Run("expired_lease_reclaimed", func(t *testing.T) {
		res := runLegacy(t, cases["v4_exhaustion_and_reclaim"])
		typ, _ := yiaddr(t, res[4])
		assert.Equal(t, dhcpv4.MessageTypeNak, typ)
		typ, ip := yiaddr(t, res[7])
		assert.Equal(t, dhcpv4.MessageTypeOffer, typ)
		assert.Equal(t, netip.MustParseAddr("192.0.2.100"), ip)
	})

	t.Run("reset_removes_file", func(t *testing.T) {
		res := runLegacy(t, cases["v4_http_static_lifecycle"])
		assert.Nil(t, res[14].File)
		assert.Equal(t, "no_listener", res[15].Outcome)
	})

	t.Run("v6_confirm_with_expired_dynamic_lease", func(t *testing.T) {
		res := runLegacy(t, lRequest{
			Op: "legacy",
			Config: lConfig{
				RangeStart6:   "2001:db8::100",
				LeaseDuration: 86400,
			},
			File: stored(storedLease("2001:db8::100", "expired-v6", 1, expired)),
			Steps: []lStep{
				p6{typ: dhcpv6.MessageTypeConfirm, n: 1, ip: "2001:db8::100"}.step(),
			},
		})
		require.Len(t, res, 1)
		require.Len(t, res[0].Writes, 1)
		msg, err := dhcpv6.MessageFromBytes(res[0].Writes[0].Payload)
		require.NoError(t, err)
		ia := msg.Options.OneIANA()
		require.NotNil(t, ia)
		addr := ia.Options.OneAddress()
		require.NotNil(t, addr)
		assert.Equal(t, dhcpv6.MessageTypeReply, msg.MessageType)
		// The Go packet encoder casts this negative duration to uint32 seconds,
		// preserving this wraparound as observable wire behavior.
		assert.Equal(t, "1193022h28m16s", addr.ValidLifetime.String())
	})

	t.Run("v6_confirm_with_half_second_expired_lease", func(t *testing.T) {
		res := runLegacy(t, lRequest{
			Op: "legacy",
			Config: lConfig{
				RangeStart6:   "2001:db8::100",
				LeaseDuration: 86400,
			},
			File: stored(storedLease(
				"2001:db8::100", "expired-v6", 1, "1999-12-31T23:59:59.5Z",
			)),
			Steps: []lStep{
				p6{typ: dhcpv6.MessageTypeConfirm, n: 1, ip: "2001:db8::100"}.step(),
			},
		})
		require.Len(t, res, 1)
		require.Len(t, res[0].Writes, 1)
		msg, err := dhcpv6.MessageFromBytes(res[0].Writes[0].Payload)
		require.NoError(t, err)
		ia := msg.Options.OneIANA()
		require.NotNil(t, ia)
		addr := ia.Options.OneAddress()
		require.NotNil(t, addr)
		assert.Equal(t, "1193046h28m15s", addr.ValidLifetime.String())
	})

	t.Run("v6_confirm_without_lease_sends_empty_reply", func(t *testing.T) {
		res := runLegacy(t, cases["v6_without_leases"])
		require.Len(t, res, 7)
		assert.Equal(t, "reply", res[1].Outcome)
		require.Len(t, res[1].Writes, 1)
		msg, err := dhcpv6.MessageFromBytes(res[1].Writes[0].Payload)
		require.NoError(t, err)
		assert.Equal(t, dhcpv6.MessageTypeReply, msg.MessageType)
		assert.Nil(t, msg.Options.OneIANA())
	})

	t.Run("v6_confirm_with_server_id_is_silent", func(t *testing.T) {
		res := runLegacy(t, lRequest{
			Op: "legacy",
			Config: lConfig{
				RangeStart6:   "2001:db8::100",
				LeaseDuration: 86400,
			},
			Steps: []lStep{
				p6{typ: dhcpv6.MessageTypeConfirm, n: 1, ip: "2001:db8::100", server: true}.step(),
			},
		})
		require.Len(t, res, 1)
		assert.Equal(t, "silent", res[0].Outcome)
		assert.Empty(t, res[0].Writes)
	})
}
