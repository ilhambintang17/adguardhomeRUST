package main

import (
	"bytes"
	"encoding/json"
	"net"
	"net/netip"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/dhcpsvc"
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

func TestBadDatabaseJSON(t *testing.T) {
	for _, op := range []string{"service_db", "legacy_db"} {
		t.Run(op, func(t *testing.T) {
			res := ask(t, request{Op: op, File: []byte("{")})
			require.Contains(t, res.Err, "decoding db:")
			require.Empty(t, res.OK)
		})
	}
}
