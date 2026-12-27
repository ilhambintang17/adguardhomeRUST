package main

import (
	"bytes"
	"fmt"
	"net"
	"os"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/stretchr/testify/require"
	yaml "go.yaml.in/yaml/v4"
)

type (
	obj = map[string]any
	arr = []any
)

// canonicalYAML encodes v the way the migrator encodes a decoded document:
// sorted keys and two-space indentation.
func canonicalYAML(t *testing.T, v any) (body []byte) {
	t.Helper()

	raw, err := yaml.Marshal(v)
	require.NoError(t, err)
	tree := obj{}
	require.NoError(t, yaml.Unmarshal(raw, &tree))

	buf := &bytes.Buffer{}
	enc := yaml.NewEncoder(buf)
	enc.SetIndent(2)
	require.NoError(t, enc.Encode(tree))

	return buf.Bytes()
}

// upstreamDNS mirrors testDNSConf in migrations_internal_test.go.
func upstreamDNS(schema int) (dns obj) {
	dns = obj{
		"port":                 53,
		"blocked_response_ttl": 10,
		"querylog_enabled":     true,
		"ratelimit":            20,
		"bootstrap_dns":        "8.8.8.8:53",
		"parental_sensitivity": 13,
		"ratelimit_whitelist":  []string{},
		"upstream_dns":         []string{"tls://1.1.1.1", "tls://1.0.0.1", "8.8.8.8"},
		"filtering_enabled":    true,
		"refuse_any":           true,
		"parental_enabled":     true,
		"bind_host":            "0.0.0.0",
		"protection_enabled":   true,
		"safesearch_enabled":   true,
		"safebrowsing_enabled": true,
	}
	if schema > 2 {
		dns["bootstrap_dns"] = []string{"8.8.8.8:53"}
	}

	return dns
}

// upstreamDisk mirrors testDiskConf in migrations_internal_test.go.
func upstreamDisk(schema int) (conf obj) {
	conf = obj{
		"language": "en",
		"filters": []filtering.FilterYAML{{
			URL:        "https://filters.adtidy.org/android/filters/111_optimized.txt",
			Name:       "Latvian filter",
			RulesCount: 100,
		}, {
			URL:        "https://easylist.to/easylistgermany/easylistgermany.txt",
			Name:       "Germany filter",
			RulesCount: 200,
		}},
		"user_rules": []string{},
		"bind_host":  "0.0.0.0",
		"bind_port":  80,
		"auth_name":  "name",
		"auth_pass":  "pass",
	}
	if schema > 1 {
		conf["dns"] = upstreamDNS(schema)
	} else {
		conf["coredns"] = upstreamDNS(schema)
	}

	return conf
}

func with(src obj, key string, val any) (dst obj) {
	dst = obj{key: val}
	for k, v := range src {
		if k != key {
			dst[k] = v
		}
	}

	return dst
}

func safeSearch(enabled bool) (o obj) {
	return obj{
		"enabled":    enabled,
		"bing":       true,
		"duckduckgo": true,
		"google":     true,
		"pixabay":    true,
		"yandex":     true,
		"youtube":    true,
	}
}

// migrationCase is one subcase of migrations_internal_test.go.  in lacks the
// schema version, which is derived from to.  A nil want with an empty wantErr
// is invalid.
type migrationCase struct {
	in      obj
	want    obj
	wantErr string
	name    string
	to      int
}

func upstreamMigrationCases() (cases []migrationCase) {
	day := timeutil.Duration(timeutil.Day)

	runtime := func(rdns bool) obj {
		return obj{"whois": true, "arp": true, "rdns": rdns, "dhcp": true, "hosts": true}
	}
	client := obj{"name": "agh-client", "ids": []string{"id1"}, "use_global_settings": true}
	v14 := func(persistent arr, rdns bool) obj {
		return obj{"persistent": persistent, "runtime_sources": runtime(rdns)}
	}
	querylog := obj{
		"enabled":      true,
		"file_enabled": true,
		"interval":     "2160h",
		"size_memory":  1000,
		"ignored":      arr{},
	}
	stats := func(enabled bool) obj {
		return obj{"enabled": enabled, "interval": 1, "ignored": arr{}}
	}
	ecs := func(enabled bool) obj {
		return obj{"edns_client_subnet": obj{"enabled": enabled, "use_custom": false, "custom_ip": ""}}
	}
	persistent := func(c obj) obj { return obj{"persistent": arr{c}} }
	blocked := func(ids arr) obj {
		return obj{"ids": ids, "schedule": obj{"time_zone": "Local"}}
	}
	filteringConf := obj{
		"filtering_enabled":         true,
		"filters_update_interval":   24,
		"parental_enabled":          false,
		"safebrowsing_enabled":      false,
		"safebrowsing_cache_size":   1048576,
		"safesearch_cache_size":     1048576,
		"parental_cache_size":       1048576,
		"safe_search":               safeSearch(false),
		"rewrites":                  arr{},
		"blocked_services":          blocked(arr{}),
		"protection_enabled":        true,
		"blocking_mode":             "custom_ip",
		"blocking_ipv4":             "1.2.3.4",
		"blocking_ipv6":             "1:2:3::4",
		"blocked_response_ttl":      10,
		"protection_disabled_until": nil,
		"parental_block_host":       "p.dns.adguard.com",
		"safebrowsing_block_host":   "s.dns.adguard.com",
	}
	logIn := obj{
		"log_file":        "/test/path.log",
		"log_max_backups": 1,
		"log_max_size":    2,
		"log_max_age":     3,
		"log_compress":    true,
		"log_localtime":   true,
		"verbose":         true,
	}
	httpConf := obj{"address": "0.0.0.0:3000", "session_ttl": "720h"}
	pprof := func(enabled bool) obj {
		return obj{"http": with(httpConf, "pprof", obj{"enabled": enabled, "port": 6060})}
	}
	ignored := func(vals ...any) obj {
		return obj{"querylog": obj{"ignored": arr(vals)}, "statistics": obj{"ignored": arr(vals)}}
	}
	ignoredMixed := func(root string) obj {
		return obj{
			"querylog":   obj{"ignored": arr{root, "example.com"}},
			"statistics": obj{"ignored": arr{root, "example.org"}},
		}
	}
	upstreams := func(all, fastest bool) obj {
		return obj{"dns": obj{"all_servers": all, "fastest_addr": fastest}}
	}
	mode := func(m proxy.UpstreamMode) obj { return obj{"dns": obj{"upstream_mode": m}} }

	v6 := func(name string, in, want arr) migrationCase {
		return migrationCase{to: 6, name: name, in: obj{"clients": in}, want: obj{"clients": want}}
	}

	return []migrationCase{
		{
			to: 2, name: "disk_conf",
			in:   upstreamDisk(1),
			want: with(upstreamDisk(2), "dns", upstreamDNS(1)),
		},
		{
			to: 3, name: "disk_conf",
			in:   upstreamDisk(2),
			want: with(upstreamDisk(2), "dns", with(upstreamDNS(2), "bootstrap_dns", arr{"8.8.8.8:53"})),
		},

		v6("no_clients", arr{}, arr{}),
		v6("client_ip", arr{obj{"ip": "127.0.0.1"}}, arr{obj{"ids": arr{"127.0.0.1"}, "ip": "127.0.0.1"}}),
		v6("client_mac", arr{obj{"mac": "mac"}}, arr{obj{"ids": arr{"mac"}, "mac": "mac"}}),
		v6(
			"client_ip_mac",
			arr{obj{"ip": "127.0.0.1", "mac": "mac"}},
			arr{obj{"ids": arr{"127.0.0.1", "mac"}, "ip": "127.0.0.1", "mac": "mac"}},
		),
		{
			to: 6, name: "inv_client_ip",
			in:      obj{"clients": arr{obj{"ip": 1, "mac": "mac"}}},
			wantErr: `client at index 0: unexpected type of "ip": int`,
		},
		{
			to: 6, name: "inv_client_mac",
			in:      obj{"clients": arr{obj{"ip": "127.0.0.1", "mac": 1}}},
			wantErr: `client at index 0: unexpected type of "mac": int`,
		},

		{
			to: 8, name: "bind_host",
			in:   obj{"dns": obj{"bind_host": "1.2.3.4"}},
			want: obj{"dns": obj{"bind_hosts": arr{"1.2.3.4"}}},
		},

		{
			to: 9, name: "with_autohost_tld",
			in:   obj{"dns": obj{"autohost_tld": "foo"}},
			want: obj{"dns": obj{"local_domain_name": "foo"}},
		},
		{to: 9, name: "without_autohost_tld", in: obj{"dns": obj{}}, want: obj{"dns": obj{}}},

		{
			to: 10, name: "success",
			in:   obj{"dns": obj{"upstream_dns": arr{"quic://8.8.8.8"}}},
			want: obj{"dns": obj{"upstream_dns": arr{"quic://8.8.8.8:784"}}},
		},
		{
			to: 10, name: "bad_yarr_type",
			in:      obj{"dns": obj{"upstream_dns": 42}},
			wantErr: `unexpected type of "upstream_dns": int`,
		},
		{
			to: 10, name: "bad_upstream_type",
			in:      obj{"dns": obj{"upstream_dns": arr{42}}},
			wantErr: `unexpected type of upstream field: int`,
		},
		{to: 10, name: "no_dns", in: obj{}, want: obj{}},
		{to: 10, name: "bad_dns", in: obj{"dns": 42}, wantErr: `unexpected type of "dns": int`},

		{
			to: 11, name: "with_rlimit",
			in:   obj{"rlimit_nofile": 42},
			want: obj{"os": obj{"group": "", "rlimit_nofile": 42, "user": ""}},
		},
		{
			to: 11, name: "without_rlimit",
			in:   obj{},
			want: obj{"os": obj{"group": "", "rlimit_nofile": 0, "user": ""}},
		},

		{
			to: 12, name: "success",
			in:   obj{"dns": obj{"querylog_interval": 1}},
			want: obj{"dns": obj{"querylog_interval": day}},
		},
		{
			to: 12, name: "fail",
			in:      obj{"dns": obj{"querylog_interval": 0.25}},
			wantErr: `unexpected type of "querylog_interval": float64`,
		},
		{to: 12, name: "no_dns", in: obj{}, want: obj{}},
		{to: 12, name: "bad_dns", in: obj{"dns": 0}, wantErr: `unexpected type of "dns": int`},
		{
			to: 12, name: "no_field",
			in:   obj{"dns": obj{}},
			want: obj{"dns": obj{"querylog_interval": timeutil.Duration(90 * 24 * time.Hour)}},
		},

		{to: 13, name: "no_dns", in: obj{}, want: obj{}},
		{to: 13, name: "no_dhcp", in: obj{"dns": obj{}}, want: obj{"dns": obj{}}},
		{
			to: 13, name: "good",
			in:   obj{"dns": obj{"local_domain_name": "lan"}, "dhcp": obj{}},
			want: obj{"dns": obj{}, "dhcp": obj{"local_domain_name": "lan"}},
		},

		{to: 14, name: "no_clients", in: obj{}, want: obj{"clients": v14(arr{}, false)}},
		{
			to: 14, name: "no_dns",
			in:   obj{"clients": arr{client}},
			want: obj{"clients": v14(arr{client}, false)},
		},
		{
			to: 14, name: "good",
			in:   obj{"clients": arr{client}, "dns": obj{"resolve_clients": true}},
			want: obj{"clients": v14(arr{client}, true), "dns": obj{}},
		},

		{
			to: 15, name: "basic",
			in: obj{"dns": obj{
				"querylog_enabled":      true,
				"querylog_file_enabled": true,
				"querylog_interval":     "2160h",
				"querylog_size_memory":  1000,
			}},
			want: obj{"querylog": querylog, "dns": obj{}},
		},
		{to: 15, name: "default_values", in: obj{"dns": obj{}}, want: obj{"querylog": querylog, "dns": obj{}}},

		{
			to: 16, name: "basic",
			in:   obj{"dns": obj{"statistics_interval": 1}},
			want: obj{"statistics": stats(true), "dns": obj{}},
		},
		{to: 16, name: "default_values", in: obj{"dns": obj{}}, want: obj{"statistics": stats(true), "dns": obj{}}},
		{
			to: 16, name: "stats_disabled",
			in:   obj{"dns": obj{"statistics_interval": 0}},
			want: obj{"statistics": stats(false), "dns": obj{}},
		},

		{to: 17, name: "basic", in: obj{"dns": obj{"edns_client_subnet": false}}, want: obj{"dns": ecs(false)}},
		{to: 17, name: "default_values", in: obj{"dns": obj{}}, want: obj{"dns": ecs(false)}},
		{to: 17, name: "is_true", in: obj{"dns": obj{"edns_client_subnet": true}}, want: obj{"dns": ecs(true)}},

		{to: 18, name: "default_values", in: obj{"dns": obj{}}, want: obj{"dns": obj{"safe_search": safeSearch(true)}}},
		{
			to: 18, name: "enabled",
			in:   obj{"dns": obj{"safesearch_enabled": true}},
			want: obj{"dns": obj{"safe_search": safeSearch(true)}},
		},
		{
			to: 18, name: "disabled",
			in:   obj{"dns": obj{"safesearch_enabled": false}},
			want: obj{"dns": obj{"safe_search": safeSearch(false)}},
		},

		{to: 19, name: "no_clients", in: obj{"clients": obj{}}, want: obj{"clients": obj{}}},
		{
			to: 19, name: "default_values",
			in:   obj{"clients": persistent(obj{"name": "localhost"})},
			want: obj{"clients": persistent(obj{"name": "localhost", "safe_search": safeSearch(true)})},
		},
		{
			to: 19, name: "enabled",
			in:   obj{"clients": persistent(obj{"name": "localhost", "safesearch_enabled": true})},
			want: obj{"clients": persistent(obj{"name": "localhost", "safe_search": safeSearch(true)})},
		},
		{
			to: 19, name: "disabled",
			in:   obj{"clients": persistent(obj{"name": "localhost", "safesearch_enabled": false})},
			want: obj{"clients": persistent(obj{"name": "localhost", "safe_search": safeSearch(false)})},
		},

		{
			to: 20, name: "success",
			in:   obj{"statistics": obj{"interval": 1}},
			want: obj{"statistics": obj{"interval": day}},
		},
		{
			to: 20, name: "success_zero",
			in:   obj{"statistics": obj{"interval": 0}},
			want: obj{"statistics": obj{"interval": day}},
		},
		{
			to: 20, name: "fail",
			in:      obj{"statistics": obj{"interval": 0.25}},
			wantErr: `unexpected type of "interval": float64`,
		},
		{to: 20, name: "no_stats", in: obj{}, want: obj{}},
		{to: 20, name: "bad_stats", in: obj{"statistics": 0}, wantErr: `unexpected type of "statistics": int`},
		{to: 20, name: "no_field", in: obj{"statistics": obj{}}, want: obj{"statistics": obj{"interval": day}}},

		{to: 21, name: "nothing", in: obj{}, want: obj{}},
		{
			to: 21, name: "no_clients",
			in:   obj{"dns": obj{"blocked_services": arr{"ok"}}},
			want: obj{"dns": obj{"blocked_services": blocked(arr{"ok"})}},
		},

		{to: 22, name: "nothing", in: obj{"clients": obj{}}, want: obj{"clients": obj{}}},
		{
			to: 22, name: "no_services",
			in:   obj{"clients": persistent(obj{"name": "localhost", "blocked_services": arr{}})},
			want: obj{"clients": persistent(obj{"name": "localhost", "blocked_services": blocked(arr{})})},
		},
		{
			to: 22, name: "services",
			in:   obj{"clients": persistent(obj{"name": "localhost", "blocked_services": arr{"ok"}})},
			want: obj{"clients": persistent(obj{"name": "localhost", "blocked_services": blocked(arr{"ok"})})},
		},

		{to: 23, name: "empty", in: obj{}, want: obj{}},
		{
			to: 23, name: "ok",
			in:   obj{"bind_host": "1.2.3.4", "bind_port": 8081, "web_session_ttl": 720},
			want: obj{"http": obj{"address": "1.2.3.4:8081", "session_ttl": "30d"}},
		},
		{
			to: 23, name: "v6_address",
			in:   obj{"bind_host": "2001:db8::1", "bind_port": 8081, "web_session_ttl": 720},
			want: obj{"http": obj{"address": "[2001:db8::1]:8081", "session_ttl": "30d"}},
		},

		{to: 24, name: "empty", in: obj{}, want: obj{}},
		{
			to: 24, name: "ok",
			in: logIn,
			want: obj{"log": obj{
				"file":        "/test/path.log",
				"max_backups": 1,
				"max_size":    2,
				"max_age":     3,
				"compress":    true,
				"local_time":  true,
				"verbose":     true,
			}},
		},
		{
			to: 24, name: "invalid",
			in:      with(logIn, "log_compress", ""),
			wantErr: `unexpected type of "log_compress": string`,
		},

		{to: 25, name: "empty", in: obj{}, want: obj{}},
		{to: 25, name: "ok", in: obj{"http": httpConf, "debug_pprof": true}, want: pprof(true)},
		{to: 25, name: "ok_disabled", in: obj{"http": httpConf, "debug_pprof": false}, want: pprof(false)},
		{
			to: 25, name: "invalid",
			in:      obj{"http": httpConf, "debug_pprof": 1},
			wantErr: `unexpected type of "debug_pprof": int`,
		},

		{to: 26, name: "empty", in: obj{}, want: obj{}},
		{
			to: 26, name: "ok",
			in:   obj{"dns": filteringConf},
			want: obj{"dns": obj{}, "filtering": filteringConf},
		},

		{to: 27, name: "empty", in: obj{}, want: obj{}},
		{to: 27, name: "single_dot", in: ignored("."), want: ignored("|.^")},
		{to: 27, name: "mixed", in: ignoredMixed("."), want: ignoredMixed("|.^")},

		{to: 28, name: "empty", in: obj{}, want: obj{}},
		{to: 28, name: "load_balance", in: upstreams(false, false), want: mode(proxy.UpstreamModeLoadBalance)},
		{to: 28, name: "parallel", in: upstreams(true, false), want: mode(proxy.UpstreamModeParallel)},
		{to: 28, name: "parallel_fastest", in: upstreams(true, true), want: mode(proxy.UpstreamModeParallel)},
		// Upstream also calls this one "load_balance".
		{to: 28, name: "fastest_addr", in: upstreams(false, true), want: mode(proxy.UpstreamModeFastestAddr)},
	}
}

// TestUpstreamMigrationCases runs every subcase of
// migrations_internal_test.go through the oracle.  TestAddQUICPortOracle
// covers TestAddQUICPort.
func TestUpstreamMigrationCases(t *testing.T) {
	for _, tc := range upstreamMigrationCases() {
		t.Run(fmt.Sprintf("v%d/%s", tc.to, tc.name), func(t *testing.T) {
			req := request{
				Body:   canonicalYAML(t, with(tc.in, "schema_version", tc.to-1)),
				Target: uint(tc.to),
			}
			res := ask[result](t, req)
			if tc.wantErr != "" {
				require.Nil(t, res.OK)
				require.Equal(t, fmt.Sprintf("migrating schema %d to %d: %s", tc.to-1, tc.to, tc.wantErr), res.Err)

				return
			}

			require.Empty(t, res.Err)
			require.NotNil(t, res.OK)
			require.True(t, res.OK.Upgraded)
			require.Equal(t, string(canonicalYAML(t, with(tc.want, "schema_version", tc.to))), string(res.OK.Body))
		})
	}
}

func TestAddrPortUpstreamCases(t *testing.T) {
	testCases := []struct {
		name    string
		in      string
		want    string
		wantErr string
	}{
		{name: "success_ip", in: "1.2.3.4", want: "1.2.3.4:1"},
		{name: "success_ip_port", in: "1.2.3.4:5", want: "1.2.3.4:5"},
		{name: "success_url", in: "tcp://1.2.3.4", want: "1.2.3.4:1"},
		{name: "success_url_port", in: "tcp://1.2.3.4:5", want: "1.2.3.4:5"},
		{
			name:    "error_invalid_ip",
			in:      "256.256.256.256",
			wantErr: "not an ip:port\nParseAddr(\"256.256.256.256\"): IPv4 field has value >255",
		},
		{
			name: "error_invalid_port",
			in:   net.JoinHostPort("1.2.3.4", "-5"),
			wantErr: "invalid port \"-5\" parsing \"1.2.3.4:-5\"\n" +
				"ParseAddr(\"1.2.3.4:-5\"): unexpected character (at \":-5\")",
		},
		{
			name: "error_invalid_url",
			in:   "tcp:://1.2.3.4",
			wantErr: "invalid port \"//1.2.3.4\" parsing \"tcp:://1.2.3.4\"\n" +
				"ParseAddr(\"tcp:://1.2.3.4\"): each colon-separated field must have at least one digit " +
				"(at \"tcp:://1.2.3.4\")",
		},
		{name: "empty", in: "", wantErr: "not an ip:port\nParseAddr(\"\"): unable to parse IP"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			res := ask[string](t, request{Op: "addr_port", Body: []byte(tc.in), DefaultPort: 1})
			require.Equal(t, tc.wantErr, res.Err)
			if tc.wantErr != "" {
				require.Nil(t, res.OK)

				return
			}

			require.NotNil(t, res.OK)
			require.Equal(t, tc.want, *res.OK)
		})
	}
}

func TestIgnoreEngineUpstreamCases(t *testing.T) {
	req := request{
		Op:      "ignore",
		Enabled: true,
		Values:  []string{"*.example.com", "example.com", "|.^"},
		// basic, root, wildcard, not_ignored.
		Hosts: []string{"example.com", ".", "www.example.com", "something.com"},
	}
	res := ask[[]bool](t, req)
	require.Empty(t, res.Err)
	require.Equal(t, &[]bool{true, true, true, false}, res.OK)

	req.Enabled = false
	res = ask[[]bool](t, req)
	require.Empty(t, res.Err)
	require.Equal(t, &[]bool{false, false, false, false}, res.OK)
}

type sessionsOut struct {
	Steps   []map[string]any `json:"steps"`
	DBFile  []byte           `json:"db_file"`
	Records []dbRecord       `json:"records"`
}

func TestSessionLoadPruningOracle(t *testing.T) {
	const start = int64(1_735_732_800)

	created := ask[sessionsOut](t, request{
		Op:  "sessions",
		Now: start,
		SessionSteps: []sessionStep{
			{Op: "new", Login: "admin"},
			{Op: "new", Login: "ghost"},
		},
	})
	require.Empty(t, created.Err)
	require.Len(t, created.OK.Records, 2)
	adminTok := created.OK.Steps[0]["token"].(string)
	require.EqualValues(t, start+3600, created.OK.Steps[0]["expire"])

	// Expire 2025-01-01T13:00:00Z, login "admin".
	record := append([]byte{0x67, 0x75, 0x3c, 0x10, 0, 5}, "admin"...)
	corrupt := []dbRecord{
		{Key: []byte("corrupt-short-00"), Value: []byte{1, 2, 3}},
		{Key: []byte("corrupt-length-0"), Value: record[:len(record)-1]},
	}

	load := func(now int64, logins ...string) (out *sessionsOut) {
		res := ask[sessionsOut](t, request{
			Op:           "sessions",
			Now:          now,
			Values:       logins,
			DBFile:       created.OK.DBFile,
			RawRecords:   corrupt,
			SessionSteps: []sessionStep{{Op: "find", Token: adminTok}},
		})
		require.Empty(t, res.Err)

		return res.OK
	}

	logins := func(records []dbRecord) (names []string) {
		names = []string{}
		for _, r := range records {
			require.Greater(t, len(r.Value), 6)
			names = append(names, string(r.Value[6:]))
		}

		return names
	}

	// The expiration instant itself is still valid; corrupt records are pruned.
	got := load(start+3600, "admin", "ghost")
	require.ElementsMatch(t, []string{"admin", "ghost"}, logins(got.Records))
	require.Equal(t, true, got.Steps[0]["found"])

	// The user of the second session no longer exists.
	got = load(start+1, "admin")
	require.Equal(t, []string{"admin"}, logins(got.Records))
	require.Equal(t, true, got.Steps[0]["found"])

	// Both sessions are expired at load time.
	got = load(start+3601, "admin", "ghost")
	require.Empty(t, got.Records)
	require.Equal(t, false, got.Steps[0]["found"])
}

func TestTLSServerNameAndPairOracle(t *testing.T) {
	cert, key, root := makeNoIPCertChain(t)
	_, otherKey, _ := makeNoIPCertChain(t)

	validate := func(name string, k []byte) (errText string, status map[string]any) {
		res := ask[map[string]any](t, request{
			Op:          "tls_validate",
			TLSValidate: &tlsValidateIn{Certificate: cert, PrivateKey: k, Root: root, ServerName: name},
		})
		require.Empty(t, res.Err)

		return (*res.OK)["error"].(string), (*res.OK)["status"].(map[string]any)
	}

	const noIP = "validating certificate pair: certificates has no IP addresses; " +
		"DNS-over-TLS won't be advertised via DDR"

	errText, status := validate("dns.example.org", key)
	require.Empty(t, errText)
	require.Equal(t, true, status["valid_chain"])
	require.Equal(t, true, status["valid_pair"])
	require.Equal(t, noIP, status["warning"])

	errText, status = validate("other.example.org", key)
	require.Empty(t, errText)
	require.Equal(t, true, status["valid_cert"])
	require.Equal(t, false, status["valid_chain"])
	require.Equal(t, true, status["valid_pair"])
	require.Equal(t, "validating certificate pair: certificate does not verify: x509: certificate is valid for "+
		"dns.example.org, not other.example.org", status["warning"])

	const mismatch = "validating certificate pair: certificate-key pair: tls: private key does not match public key"
	errText, status = validate("dns.example.org", otherKey)
	require.Equal(t, mismatch, errText)
	require.Equal(t, true, status["valid_cert"])
	require.Equal(t, true, status["valid_key"])
	require.Equal(t, false, status["valid_pair"])
}

// TestHomeConfigOracle loads a sparse configuration with the production startup
// code and compares the rewritten file byte for byte.  Run with
// AGH_ORACLE_UPDATE=1 to regenerate the expected file.
func TestHomeConfigOracle(t *testing.T) {
	const golden = "testdata/home_config.yaml"

	in, err := os.ReadFile("testdata/home_config_input.yaml")
	require.NoError(t, err)

	res := ask[map[string][]byte](t, request{Op: "home_config", Body: in})
	require.Empty(t, res.Err)
	got := (*res.OK)["body"]

	if os.Getenv("AGH_ORACLE_UPDATE") == "1" {
		require.NoError(t, os.WriteFile(golden, got, 0o644))
	}

	want, err := os.ReadFile(golden)
	require.NoError(t, err)
	require.Equal(t, string(want), string(got))
}
