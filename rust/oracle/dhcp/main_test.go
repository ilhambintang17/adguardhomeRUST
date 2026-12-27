package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type wireAnswer struct {
	OK  json.RawMessage `json:"ok"`
	Err string          `json:"err"`
}

func ask(t *testing.T, req request) (res wireAnswer) {
	t.Helper()

	var in, out bytes.Buffer
	require.NoError(t, json.NewEncoder(&in).Encode(req))
	require.NoError(t, run(t.Context(), &in, &out))
	require.NoError(t, json.Unmarshal(out.Bytes(), &res))

	return res
}

func TestScriptAndBothDatabaseReaders(t *testing.T) {
	a := &dhcpsvc.Lease{
		IP:       netip.MustParseAddr("192.0.2.101"),
		Hostname: "initial",
		HWAddr:   net.HardwareAddr{2, 0, 0, 0, 0, 1},
		IsStatic: true,
	}
	b := &dhcpsvc.Lease{
		IP:       netip.MustParseAddr("2001:db8::102"),
		Hostname: "station-v6",
		HWAddr:   net.HardwareAddr{2, 0, 0, 0, 0, 2},
		IsStatic: true,
	}
	updated := a.Clone()
	updated.Hostname = "station-v4"
	res := ask(t, request{Op: "script", Steps: []step{
		{Op: "add", Lease: a},
		{Op: "add", Lease: b},
		{Op: "add", Lease: a},
		{Op: "update", Lease: updated},
		{Op: "list"},
		{Op: "host", IP: a.IP},
		{Op: "ip", Host: b.Hostname},
		{Op: "mac", IP: b.IP},
	}})
	require.Empty(t, res.Err)
	var script struct {
		Steps []wireAnswer `json:"steps"`
		File  []byte       `json:"file"`
	}
	require.NoError(t, json.Unmarshal(res.OK, &script))
	require.Len(t, script.Steps, 8)
	require.Contains(t, script.Steps[2].Err, "adding lease")
	require.JSONEq(t, `"station-v4"`, string(script.Steps[5].OK))
	require.JSONEq(t, `"2001:db8::102"`, string(script.Steps[6].OK))
	require.JSONEq(t, `"AgAAAAAC"`, string(script.Steps[7].OK))
	require.NotEmpty(t, script.File)

	for _, op := range []string{"service_db", "legacy_db"} {
		t.Run(op, func(t *testing.T) {
			reopened := ask(t, request{Op: op, File: script.File})
			require.Empty(t, reopened.Err)
			var leases []*dhcpsvc.Lease
			require.NoError(t, json.Unmarshal(reopened.OK, &leases))
			require.Equal(t, []*dhcpsvc.Lease{updated, b}, leases)
		})
	}
}

func TestLeaseValidation(t *testing.T) {
	res := ask(t, request{Op: "validate_lease", Lease: &dhcpsvc.Lease{}})
	require.Contains(t, res.Err, "IP: invalid IP: must be valid")
	require.Contains(t, res.Err, "HWAddr:")
}

func TestICMPValidationOracle(t *testing.T) {
	t.Run("checker", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			conf *frameICMPValidationConfig
			want string
		}{
			{name: "nil_conf", want: "no value"},
			{
				name: "valid",
				conf: &frameICMPValidationConfig{Clock: true, Dialer: true, Logger: true, TimeoutMilliseconds: 100},
			},
			{
				name: "zero_timeout",
				conf: &frameICMPValidationConfig{Clock: true, Dialer: true, Logger: true},
				want: "c.Timeout: not positive: 0s",
			},
			{
				name: "nil_dialer",
				conf: &frameICMPValidationConfig{Clock: true, Logger: true, TimeoutMilliseconds: 100},
				want: "c.Dialer: no value",
			},
			{
				name: "nil_clock",
				conf: &frameICMPValidationConfig{Dialer: true, Logger: true, TimeoutMilliseconds: 100},
				want: "c.Clock: no value",
			},
			{
				name: "nil_logger",
				conf: &frameICMPValidationConfig{Clock: true, Dialer: true, TimeoutMilliseconds: 100},
				want: "c.Logger: no value",
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := ask(t, request{Op: "validate_icmp_checker", ICMPValidation: tc.conf})
				assert.Equal(t, tc.want, res.Err)
			})
		}
	})

	t.Run("default_dialer", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			conf *frameICMPValidationConfig
			want string
		}{
			{name: "nil_conf", want: "no value"},
			{name: "valid", conf: &frameICMPValidationConfig{Logger: true}},
			{name: "nil_logger", conf: &frameICMPValidationConfig{}, want: "conf.Logger: no value"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				res := ask(t, request{Op: "validate_icmp_dialer", ICMPValidation: tc.conf})
				assert.Equal(t, tc.want, res.Err)
			})
		}
	})
}

func TestBadDatabaseJSON(t *testing.T) {
	for _, op := range []string{"service_db", "legacy_db"} {
		t.Run(op, func(t *testing.T) {
			res := ask(t, request{Op: op, File: []byte("{")})
			require.Contains(t, res.Err, "decoding db:")
			require.Empty(t, res.OK)
		})
	}
}

func TestJSONDatabaseLoadEdgeOracle(t *testing.T) {
	valid := dbFileLease{
		IP:       netip.MustParseAddr("192.0.2.101"),
		Hostname: "valid-client",
		HWAddr:   "02:00:00:00:00:01",
		IsStatic: true,
	}
	invalidMAC := valid
	invalidMAC.IP = netip.MustParseAddr("192.0.2.102")
	invalidMAC.HWAddr = "not-a-mac"
	invalidExpiry := dbFileLease{
		IP:       netip.MustParseAddr("192.0.2.103"),
		Expiry:   "not-an-expiry",
		Hostname: "bad-expiry",
		HWAddr:   "02:00:00:00:00:03",
	}

	for _, tc := range []struct {
		name string
		file []byte
		want []*dhcpsvc.Lease
	}{
		{name: "missing_file"},
		{name: "empty_envelope", file: []byte(`{}`)},
		{name: "unknown_version_ignored", file: mustEncodeDB(t, &dbFile{Version: 999})},
		{
			name: "invalid_rows_skipped",
			file: mustEncodeDB(t, &dbFile{Version: 1, Leases: []dbFileLease{valid, invalidMAC, invalidExpiry}}),
			want: []*dhcpsvc.Lease{{
				IP:       valid.IP,
				Hostname: valid.Hostname,
				HWAddr:   net.HardwareAddr{2, 0, 0, 0, 0, 1},
				IsStatic: true,
			}},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "service_db", File: tc.file})
			require.Empty(t, res.Err)
			var got []*dhcpsvc.Lease
			require.NoError(t, json.Unmarshal(res.OK, &got))
			require.Equal(t, tc.want, got)
		})
	}
}

func TestLegacyDatabaseEnvelopeTypeOracle(t *testing.T) {
	for _, tc := range []struct {
		name    string
		file    []byte
		wantErr bool
	}{
		{name: "null_root", file: []byte("null")},
		{name: "array_root", file: []byte("[]"), wantErr: true},
		{name: "string_version", file: []byte(`{"version":"1"}`), wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{Op: "legacy_db", File: tc.file})
			if tc.wantErr {
				require.Contains(t, res.Err, "decoding db:")
				require.Empty(t, res.OK)

				return
			}

			require.Empty(t, res.Err)
			require.JSONEq(t, `[]`, string(res.OK))
		})
	}
}

func TestLegacyIPRangeConstructorErrorsOracle(t *testing.T) {
	for _, tc := range []struct {
		name       string
		start, end string
	}{
		{name: "start_after_end", start: "192.0.2.110", end: "192.0.2.100"},
		{name: "start_equals_end", start: "192.0.2.100", end: "192.0.2.100"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			res := ask(t, request{
				Op: "validate_legacy_v4",
				Validation: &frameValidationConfig{
					GatewayIP:  "192.0.2.1",
					SubnetMask: "255.255.255.0",
					RangeStart: tc.start,
					RangeEnd:   tc.end,
				},
			})
			require.Contains(t, res.Err, "invalid ip range: start is greater than or equal to end")
		})
	}
}

func TestStaticLeaseMutationOracle(t *testing.T) {
	a := &dhcpsvc.Lease{
		IP:       netip.MustParseAddr("192.0.2.110"),
		Hostname: "alpha",
		HWAddr:   net.HardwareAddr{2, 0, 0, 0, 0, 10},
		IsStatic: true,
	}
	b := &dhcpsvc.Lease{
		IP:       netip.MustParseAddr("192.0.2.111"),
		Hostname: "beta",
		HWAddr:   net.HardwareAddr{2, 0, 0, 0, 0, 11},
		IsStatic: true,
	}
	seed := mustEncodeDB(t, &dbFile{Version: 1, Leases: []dbFileLease{
		{IP: a.IP, Hostname: a.Hostname, HWAddr: a.HWAddr.String(), IsStatic: true},
		{IP: b.IP, Hostname: b.Hostname, HWAddr: b.HWAddr.String(), IsStatic: true},
	}})
	unknown := &dhcpsvc.Lease{
		IP:       netip.MustParseAddr("192.0.2.112"),
		Hostname: "gamma",
		HWAddr:   net.HardwareAddr{2, 0, 0, 0, 0, 12},
		IsStatic: true,
	}
	duplicateIP := a.Clone()
	duplicateIP.IP = b.IP
	duplicateHostname := a.Clone()
	duplicateHostname.Hostname = "BETA"

	res := ask(t, request{Op: "script", File: seed, Steps: []step{
		{Op: "update", Lease: unknown},
		{Op: "update", Lease: duplicateIP},
		{Op: "update", Lease: duplicateHostname},
		{Op: "list"},
	}})
	require.Empty(t, res.Err)
	var got struct {
		Steps []wireAnswer `json:"steps"`
	}
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Steps, 4)
	require.Contains(t, got.Steps[0].Err, "no lease for mac")
	require.Contains(t, got.Steps[1].Err, "already exists")
	require.Contains(t, got.Steps[2].Err, "already exists")
	var leases []*dhcpsvc.Lease
	require.NoError(t, json.Unmarshal(got.Steps[3].OK, &leases))
	require.Equal(t, []*dhcpsvc.Lease{a, b}, leases)
}

func TestBlockedLeaseRemovalOracle(t *testing.T) {
	blocked := &dhcpsvc.Lease{
		IP:     netip.MustParseAddr("192.0.2.120"),
		Expiry: time.Date(2030, 1, 1, 0, 0, 0, 0, time.UTC),
		HWAddr: net.HardwareAddr{0, 0, 0, 0, 0, 0},
	}
	seed := mustEncodeDB(t, &dbFile{Version: 1, Leases: []dbFileLease{{
		IP:       blocked.IP,
		Expiry:   blocked.Expiry.Format(time.RFC3339),
		HWAddr:   blocked.HWAddr.String(),
		IsStatic: false,
	}}})

	res := ask(t, request{Op: "script", File: seed, Steps: []step{
		{Op: "remove", Lease: blocked},
		{Op: "list"},
	}})
	require.Empty(t, res.Err)
	var got struct {
		Steps []wireAnswer `json:"steps"`
		File  []byte       `json:"file"`
	}
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Steps, 2)
	require.Empty(t, got.Steps[0].Err)
	var leases []*dhcpsvc.Lease
	require.NoError(t, json.Unmarshal(got.Steps[1].OK, &leases))
	require.Empty(t, leases)
	require.NotContains(t, string(got.File), `"192.0.2.120"`)
}

func mustEncodeDB(t *testing.T, f *dbFile) (data []byte) {
	t.Helper()
	data, err := encodeDB(f)
	require.NoError(t, err)
	return data
}

func TestHTTPRoutes(t *testing.T) {
	res := ask(t, request{Op: "http_routes"})
	require.Empty(t, res.Err)
	var got struct {
		Routes []struct {
			Method string `json:"method"`
			Path   string `json:"path"`
		} `json:"routes"`
	}
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.ElementsMatch(t, []struct {
		Method string `json:"method"`
		Path   string `json:"path"`
	}{
		{Method: "GET", Path: "/control/dhcp/status"},
		{Method: "GET", Path: "/control/dhcp/interfaces"},
		{Method: "POST", Path: "/control/dhcp/set_config"},
		{Method: "POST", Path: "/control/dhcp/find_active_dhcp"},
		{Method: "POST", Path: "/control/dhcp/add_static_lease"},
		{Method: "POST", Path: "/control/dhcp/remove_static_lease"},
		{Method: "POST", Path: "/control/dhcp/update_static_lease"},
		{Method: "POST", Path: "/control/dhcp/reset"},
		{Method: "POST", Path: "/control/dhcp/reset_leases"},
	}, got.Routes)
}

func TestHTTPRouteCalls(t *testing.T) {
	res := ask(t, request{
		Op: "http",
		Calls: []httpCall{
			{Method: "GET", Path: "/control/dhcp/status"},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.101","hostname":"client"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.102","hostname":"client-updated"}`},
			{Method: "GET", Path: "/control/dhcp/status"},
			{Method: "POST", Path: "/control/dhcp/remove_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.102","hostname":"client-updated"}`},
			{Method: "POST", Path: "/control/dhcp/reset_leases"},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: "{"},
			{Method: "GET", Path: "/control/dhcp/add_static_lease"},
			{Method: "POST", Path: "/control/dhcp/set_config", Body: `{"enabled":false,"interface_name":"test0","v4":{"gateway_ip":"192.0.2.1","range_start":"192.0.2.100","range_end":"192.0.2.200","subnet_mask":"255.255.255.0","lease_duration":86400}}`},
			{Method: "POST", Path: "/control/dhcp/reset"},
			{Method: "GET", Path: "/control/dhcp/status"},
		},
	})
	require.Empty(t, res.Err)
	var got httpResult
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Calls, 11)
	require.Equal(t, []int{
		200, 200, 200, 200, 200, 200, 400, 405, 200, 200, 200,
	}, []int{
		got.Calls[0].Status,
		got.Calls[1].Status,
		got.Calls[2].Status,
		got.Calls[3].Status,
		got.Calls[4].Status,
		got.Calls[5].Status,
		got.Calls[6].Status,
		got.Calls[7].Status,
		got.Calls[8].Status,
		got.Calls[9].Status,
		got.Calls[10].Status,
	})
	require.Contains(t, got.Calls[3].Body, "client-updated")
	require.Contains(t, got.Calls[3].Body, "192.0.2.102")

	// The file follows each change: add, update, remove, then reset removes it.
	file := func(i int) string {
		require.NotNil(t, got.Calls[i].File, "call %d", i)

		return *got.Calls[i].File
	}
	require.Nil(t, got.Calls[0].File)
	require.Contains(t, file(1), `"ip":"192.0.2.101","hostname":"client"`)
	require.Contains(t, file(2), `"ip":"192.0.2.102","hostname":"client-updated"`)
	require.NotContains(t, file(2), "192.0.2.101")
	require.Equal(t, `{"version":1,"leases":[]}`, file(4))
	require.Equal(t, `{"version":1,"leases":[]}`, file(5))
	require.Nil(t, got.Calls[9].File)
}

func TestHTTPRouteValidationCalls(t *testing.T) {
	res := ask(t, request{
		Op: "http",
		Calls: []httpCall{
			{Method: "POST", Path: "/control/dhcp/find_active_dhcp", Body: "{"},
			{Method: "POST", Path: "/control/dhcp/find_active_dhcp", Body: `{}`},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"","hostname":"client"}`},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"bad-mac","ip":"192.0.2.101","hostname":"client"}`},
			{Method: "POST", Path: "/control/dhcp/remove_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.101","hostname":"missing"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.101","hostname":"missing"}`},
			{Method: "POST", Path: "/control/dhcp/set_config", Body: `{"enabled":true,"interface_name":"oracle0","v4":{"gateway_ip":"192.0.2.150","range_start":"192.0.2.100","range_end":"192.0.2.200","subnet_mask":"255.255.255.0","lease_duration":86400}}`},
			{Method: "POST", Path: "/control/dhcp/set_config", Body: `{"enabled":true,"interface_name":"oracle0","v6":{"range_start":"192.0.2.100","lease_duration":0}}`},
			{Method: "POST", Path: "/control/dhcp/set_config", Body: `{"enabled":true,"interface_name":"oracle0"}`},
		},
	})
	require.Empty(t, res.Err)
	var got httpResult
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Calls, 9)
	for i, want := range []int{400, 400, 400, 400, 200, 400, 400, 400, 400} {
		require.Equal(t, want, got.Calls[i].Status, "call %d: %s", i, got.Calls[i].Body)
	}
	require.Contains(t, got.Calls[6].Body, "bad dhcpv4 configuration")
	require.Contains(t, got.Calls[7].Body, "configuration must be complete")
	require.Contains(t, got.Calls[8].Body, "configuration must be complete")
}

func TestHTTPStaticLeaseRoutes(t *testing.T) {
	res := ask(t, request{
		Op: "http",
		Calls: []httpCall{
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.101","hostname":"first"}`},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.101","hostname":"first"}`},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:02","ip":"192.0.2.102","hostname":"second"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:ff","ip":"192.0.2.101","hostname":"first"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.102","hostname":"first"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.101","hostname":"second"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:01","ip":"192.0.2.103","hostname":"first-updated"}`},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:03","ip":"2001:db8::101","hostname":"v6-client"}`},
			{Method: "POST", Path: "/control/dhcp/update_static_lease", Body: `{"mac":"02:00:00:00:00:03","ip":"2001:db8::102","hostname":"v6-updated"}`},
			{Method: "POST", Path: "/control/dhcp/add_static_lease", Body: `{"mac":"02:00:00:00:00:04","ip":"192.0.2.104","hostname":""}`},
		},
	})
	require.Empty(t, res.Err)
	var got httpResult
	require.NoError(t, json.Unmarshal(res.OK, &got))
	require.Len(t, got.Calls, 10)
	require.NotNil(t, got.Calls[9].File)
	for _, ip := range []string{"192.0.2.103", "192.0.2.102", "192.0.2.104", "2001:db8::102"} {
		require.Contains(t, *got.Calls[9].File, `"ip":"`+ip+`"`)
	}
	wantStatus := []int{200, 400, 200, 400, 400, 400, 200, 200, 200, 200}
	for i, want := range wantStatus {
		require.Equal(t, want, got.Calls[i].Status, "call %d: %s", i, got.Calls[i].Body)
	}
	require.Contains(t, got.Calls[3].Body, "can't find lease")
	require.Contains(t, got.Calls[4].Body, "ip address: duplicated value")
	require.Contains(t, got.Calls[5].Body, "hostname: duplicated value")
}
