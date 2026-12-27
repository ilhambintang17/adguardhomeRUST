package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/netip"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

func ask(t *testing.T, req request) (res answer) {
	t.Helper()

	var in, out bytes.Buffer
	require.NoError(t, json.NewEncoder(&in).Encode(req))
	require.NoError(t, run(t.Context(), &in, &out))
	require.NoError(t, json.Unmarshal(out.Bytes(), &res))

	return res
}

func TestFilterCheckOracle(t *testing.T) {
	res := ask(t, request{
		Op: "filter_check",
		FilterCheck: &filterCheckReq{
			BlockFilters:      []filterListIn{{ID: 1, Data: "||ads.example.org^\n0.0.0.0 tracked.test\n"}},
			AllowFilters:      []filterListIn{{ID: 2, Data: "@@||ok.ads.example.org^\n"}},
			FilteringEnabled:  true,
			ProtectionEnabled: true,
			Host:              "ads.example.org",
			QType:             dns.TypeA,
		},
	})
	require.Empty(t, res.Err)
	raw, _ := json.Marshal(res.OK)
	require.Contains(t, string(raw), filtering.FilteredBlockList.String())

	allow := ask(t, request{
		Op: "filter_check",
		FilterCheck: &filterCheckReq{
			BlockFilters:      []filterListIn{{ID: 1, Data: "||ads.example.org^\n"}},
			AllowFilters:      []filterListIn{{ID: 2, Data: "@@||ok.ads.example.org^\n"}},
			FilteringEnabled:  true,
			ProtectionEnabled: true,
			Host:              "ok.ads.example.org",
			QType:             dns.TypeA,
		},
	})
	require.Empty(t, allow.Err)
	allowRaw, _ := json.Marshal(allow.OK)
	require.Contains(t, string(allowRaw), filtering.NotFilteredAllowList.String())

	sb := ask(t, request{
		Op: "filter_check",
		FilterCheck: &filterCheckReq{
			FilteringEnabled:  true,
			ProtectionEnabled: true,
			SafeBrowsingOn:    true,
			SafeBrowsing:      []string{"evil.example.org"},
			Host:              "evil.example.org",
			QType:             dns.TypeA,
		},
	})
	require.Empty(t, sb.Err)
	sbRaw, _ := json.Marshal(sb.OK)
	require.Contains(t, string(sbRaw), filtering.FilteredSafeBrowsing.String())

	svc := ask(t, request{
		Op: "filter_check",
		FilterCheck: &filterCheckReq{
			FilteringEnabled:  true,
			ProtectionEnabled: true,
			BlockedServices:   []string{"youtube"},
			ApplyServiceList:  true,
			Host:              "youtube.com",
			QType:             dns.TypeA,
		},
	})
	require.Empty(t, svc.Err)
	svcRaw, _ := json.Marshal(svc.OK)
	require.Contains(t, string(svcRaw), filtering.FilteredBlockedService.String())
	require.Contains(t, string(svcRaw), `"ServiceName":"youtube"`)

	ss := ask(t, request{
		Op: "filter_check",
		FilterCheck: &filterCheckReq{
			FilteringEnabled:  true,
			ProtectionEnabled: true,
			SafeSearch:        safeSearchIn{Enabled: true, Google: true},
			Host:              "www.google.com",
			QType:             dns.TypeA,
		},
	})
	require.Empty(t, ss.Err)
	ssRaw, _ := json.Marshal(ss.OK)
	require.Contains(t, string(ssRaw), filtering.FilteredSafeSearch.String())

	rw := ask(t, request{
		Op: "filter_check",
		FilterCheck: &filterCheckReq{
			FilteringEnabled:  true,
			ProtectionEnabled: true,
			RewritesEnabled:   true,
			Rewrites: []rewriteIn{{
				Domain:  "*.local.example",
				Answer:  "192.0.2.55",
				Enabled: true,
			}},
			Host:  "box.local.example",
			QType: dns.TypeA,
		},
	})
	require.Empty(t, rw.Err)
	rwRaw, _ := json.Marshal(rw.OK)
	require.Contains(t, string(rwRaw), "192.0.2.55")
}

func TestClientScriptOracle(t *testing.T) {
	res := ask(t, request{
		Op: "client_script",
		Client: &clientReq{
			InitialClients: []persistentIn{{
				Name:                  "kids-tablet",
				IDs:                   []string{"192.0.2.10/32", "aa:bb:cc:dd:ee:ff", "kids-cid"},
				Tags:                  []string{"user_child"},
				UseOwnSettings:        true,
				FilteringEnabled:      true,
				ParentalEnabled:       true,
				UseOwnBlockedServices: true,
				BlockedServices:       []string{"youtube"},
			}},
			DHCPLeases: []dhcpLeaseIn{{
				IP:       "192.0.2.42",
				Hostname: "kids-mac-lease",
				MAC:      "aa:bb:cc:dd:ee:ff",
			}},
			Steps: []clientStep{
				{Op: "find", ID: "kids-cid"},
				{Op: "find_loose", IP: "192.0.2.42"},
				{Op: "apply_filtering", IP: "192.0.2.42"},
				{Op: "whois_parse", IP: "8.8.8.8", WhoisReplies: []string{"OrgName: Google LLC\nCountry: US\nCity: Mountain View\n"}},
			},
		},
	})
	require.Empty(t, res.Err)
	raw, _ := json.Marshal(res.OK)
	var out struct {
		Steps []struct {
			OK  map[string]any `json:"ok"`
			Err string         `json:"err"`
		} `json:"steps"`
	}
	require.NoError(t, json.Unmarshal(raw, &out))
	require.Len(t, out.Steps, 4)
	for _, s := range out.Steps {
		require.Empty(t, s.Err)
	}
	require.Equal(t, "kids-tablet", out.Steps[0].OK["name"])
	require.Equal(t, "kids-tablet", out.Steps[1].OK["name"])
	require.Equal(t, "kids-tablet", out.Steps[2].OK["client_name"])
	require.Equal(t, true, out.Steps[2].OK["parental"])
	require.Equal(t, []any{"youtube"}, out.Steps[2].OK["blocked_services"])
	require.Equal(t, "Google LLC", out.Steps[3].OK["info"].(map[string]any)["orgname"])
}

func TestQueryLogAndStatsOracle(t *testing.T) {
	qlRes := ask(t, request{
		Op: "querylog_script",
		QueryLog: &queryLogReq{
			RotationHours: 24,
			MemSize:       10,
			Enabled:       true,
			FileEnabled:   true,
			Anonymize:     true,
			Ignored:       []string{"ignore.example.org"},
			Steps: []queryLogStep{
				{Op: "anonymize", ClientIP: "192.0.2.99"},
				{Op: "should_log", Host: "ignore.example.org"},
				{Op: "add", Host: "logged.example.org", ClientIP: "192.0.2.99", AnswerIP: "1.1.1.1", Upstream: "127.0.0.1:53"},
				{Op: "search", Query: "search=logged.example.org&limit=10"},
				{Op: "shutdown"},
			},
		},
	})
	require.Empty(t, qlRes.Err)
	rawQL, _ := json.Marshal(qlRes.OK)
	require.Contains(t, string(rawQL), "192.0.0.0")
	qlSteps := (*qlRes.OK).(map[string]any)["steps"].([]any)
	require.Equal(t, false, qlSteps[1].(map[string]any)["ok"])
	require.Contains(t, string(rawQL), "logged.example.org")

	// Pre-seeded querylog.json + querylog.json.1 with recent timestamps (within 24h so startup checkAndRotate preserves both) and pagination via older_than.
	tOld := time.Now().UTC().Add(-2 * time.Minute).Truncate(time.Second).Format(time.RFC3339Nano)
	tNew := time.Now().UTC().Add(-1 * time.Minute).Truncate(time.Second).Format(time.RFC3339Nano)
	file1 := fmt.Sprintf(`{"IP":"192.0.2.1","T":%q,"QH":"old1.example","QT":"A","QC":"IN","Result":{},"Elapsed":1000}`+"\n", tOld)
	file0 := fmt.Sprintf(`{"IP":"192.0.2.2","T":%q,"QH":"new2.example","QT":"A","QC":"IN","Result":{},"Elapsed":1000}`+"\n", tNew)
	paged := ask(t, request{
		Op: "querylog_script",
		QueryLog: &queryLogReq{
			RotationHours: 24,
			MemSize:       10,
			Enabled:       true,
			FileEnabled:   true,
			FileJSON1:     []byte(file1),
			FileJSON:      []byte(file0),
			Steps: []queryLogStep{
				{Op: "search", Query: "limit=1"},
				{Op: "search", Query: fmt.Sprintf("older_than=%s&limit=1", tNew)},
			},
		},
	})
	require.Empty(t, paged.Err)
	pagedSteps := (*paged.OK).(map[string]any)["steps"].([]any)
	s0, _ := json.Marshal(pagedSteps[0])
	s1, _ := json.Marshal(pagedSteps[1])
	require.Contains(t, string(s0), "new2.example")
	require.Contains(t, string(s1), "old1.example")

	// Multi-day (>7d) stats rollup + reopen DB round-trip.
	stRes := ask(t, request{
		Op: "stats_script",
		Stats: &statsReq{
			LimitHours: 240, // 10 days -> time_units="days"
			Enabled:    true,
			Ignored:    []string{"ignored-stat.example.org"},
			InitialID:  500_000,
			Steps: []statsStep{
				{Op: "should_count", Domain: "ignored-stat.example.org"},
				{Op: "update", Domain: "example.com", Client: "192.0.2.10", Result: int(stats.RNotFiltered), DurationMs: 5},
				{Op: "update", Domain: "ads.example.com", Client: "192.0.2.10", Result: int(stats.RFiltered), DurationMs: 1},
				{Op: "top_clients_ip", TopLimit: 5},
				{Op: "get_stats"},
				{Op: "close"},
			},
		},
	})
	require.Empty(t, stRes.Err)
	rawSt, _ := json.Marshal(stRes.OK)
	require.Contains(t, string(rawSt), `"time_units":"days"`)
	require.Contains(t, string(rawSt), `"num_dns_queries":2`)
	require.Contains(t, string(rawSt), `"num_blocked_filtering":1`)

	var stOut struct {
		DBFile []byte `json:"db_file"`
	}
	require.NoError(t, json.Unmarshal(rawSt, &stOut))
	require.NotEmpty(t, stOut.DBFile)

	reopened := ask(t, request{
		Op: "stats_script",
		Stats: &statsReq{
			LimitHours: 240,
			Enabled:    true,
			InitialID:  500_000,
			DBFile:     stOut.DBFile,
			Steps:      []statsStep{{Op: "get_stats"}},
		},
	})
	require.Empty(t, reopened.Err)
	rawRe, _ := json.Marshal(reopened.OK)
	require.Contains(t, string(rawRe), `"num_dns_queries":2`)
}

func TestDNSForwardScriptOracle(t *testing.T) {
	prefix := netip.MustParsePrefix("64:ff9b::/96").String()
	res := ask(t, request{
		Op: "dnsforward_script",
		DNSForward: &dnsForwardReq{
			Filtering: filterCheckReq{
				BlockFilters:      []filterListIn{{ID: 1, Data: "||blocked.test^\n||badcname.test^\n"}},
				FilteringEnabled:  true,
				ProtectionEnabled: true,
			},
			StubRecords: []stubRecordIn{
				{Host: "ok.test", A: []string{"192.0.2.1"}},
				{Host: "v4only.test", A: []string{"192.0.2.9"}},
				{Host: "alias.bad.test", CNAME: "badcname.test", A: []string{"192.0.2.2"}},
			},
			DHCPLeases: []dhcpLeaseIn{{
				IP:       "192.0.2.50",
				Hostname: "laptop",
				MAC:      "aa:bb:cc:dd:ee:01",
			}},
			LocalDomain:       "lan",
			DisallowedClients: []string{"192.0.2.200"},
			HandleDDR:         true,
			RefuseAny:         true,
			ServerName:        "dns.example.org",
			HTTPSPorts:        []uint16{443},
			DNS64Prefixes:     []string{prefix},
			Queries: []dnsForwardQuery{
				{Host: "ok.test", QType: dns.TypeA},
				{Host: "blocked.test", QType: dns.TypeA},
				{Host: "alias.bad.test", QType: dns.TypeA},
				{Host: "laptop.lan", QType: dns.TypeA, Private: true},
				{Host: "v4only.test", QType: dns.TypeAAAA},
				{Host: "_dns.resolver.arpa", QType: dns.TypeSVCB},
				{Host: "ok.test", QType: dns.TypeANY, ViaUDP: true},
				{Host: "ok.test", QType: dns.TypeA, RemoteAddr: "192.0.2.200:5555"},
			},
		},
	})
	require.Empty(t, res.Err)
	raw, _ := json.Marshal(res.OK)
	var out dnsForwardOut
	require.NoError(t, json.Unmarshal(raw, &out))
	require.Len(t, out.Steps, 8)
	require.Contains(t, out.Steps[0].Answers[0], "192.0.2.1")
	require.Contains(t, out.Steps[1].Answers[0], "0.0.0.0")
	require.Contains(t, out.Steps[2].Answers[0], "0.0.0.0")
	require.Contains(t, out.Steps[3].Answers[0], "192.0.2.50")
	require.Contains(t, out.Steps[4].Answers[0], "64:ff9b::c000:209")
	require.Contains(t, out.Steps[5].Answers[0], "dns.example.org.")
	require.Equal(t, dns.RcodeNotImplemented, *out.Steps[6].RCode)
	require.True(t, out.Steps[7].BlockedClient)
	require.True(t, out.Steps[7].Dropped)
	require.Nil(t, out.Steps[7].RCode)
}
