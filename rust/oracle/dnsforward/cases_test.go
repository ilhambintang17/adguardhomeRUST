package dnsforwardoracle_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime/golden"
	"github.com/miekg/dns"
)

type forwardStep struct {
	BlockedClient bool     `json:"blocked_client"`
	BlockedRule   string   `json:"blocked_rule"`
	Dropped       bool     `json:"dropped"`
	Error         string   `json:"error"`
	RCode         *int     `json:"rcode"`
	Answers       []string `json:"answers"`
	Reason        string   `json:"reason"`
	Trace         []string `json:"trace"`
}

type forwardOut struct {
	Steps    []forwardStep `json:"steps"`
	QueryLog string        `json:"querylog_json"`
}

func matchDoHRoute(route, path string) (pattern, clientID string, status int) {
	mux := http.NewServeMux()
	mux.Handle(route, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		pattern = r.Pattern
		clientID = r.PathValue("ClientID")
	}))
	w := httptest.NewRecorder()
	mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))

	return pattern, clientID, w.Code
}

func TestDoHClientIDTrailingSlashRequiresMatchedRoute(t *testing.T) {
	const path = "/dns-query/kid/"

	pattern, clientID, status := matchDoHRoute("GET /dns-query/{ClientID}", path)
	if pattern != "" || clientID != "" || status != http.StatusNotFound {
		t.Fatalf("default route match = (%q, %q, %d), want no route and 404", pattern, clientID, status)
	}

	pattern, clientID, status = matchDoHRoute("GET /dns-query/{ClientID}/", path)
	if pattern != "GET /dns-query/{ClientID}/" || clientID != "kid" || status != http.StatusOK {
		t.Fatalf("slash route match = (%q, %q, %d), want slash route, kid, 200", pattern, clientID, status)
	}
}

func TestDoHClientIDExplicitSlashRouteMatchesSubpath(t *testing.T) {
	const path = "/dns-query/kid/extra"

	pattern, clientID, status := matchDoHRoute("GET /dns-query/{ClientID}", path)
	if pattern != "" || clientID != "" || status != http.StatusNotFound {
		t.Fatalf("default route match = (%q, %q, %d), want no route and 404", pattern, clientID, status)
	}

	pattern, clientID, status = matchDoHRoute("GET /dns-query/{ClientID}/", path)
	if pattern != "GET /dns-query/{ClientID}/" || clientID != "kid" || status != http.StatusOK {
		t.Fatalf("slash route match = (%q, %q, %d), want slash route, kid, 200", pattern, clientID, status)
	}
}

func TestDoHClientIDExplicitCustomSuffixRouteMatchesSubpath(t *testing.T) {
	const path = "/dns-query/kid/edit/extra"

	pattern, clientID, status := matchDoHRoute("GET /dns-query/{ClientID}", path)
	if pattern != "" || clientID != "" || status != http.StatusNotFound {
		t.Fatalf("default route match = (%q, %q, %d), want no route and 404", pattern, clientID, status)
	}

	pattern, clientID, status = matchDoHRoute("GET /dns-query/{ClientID}/edit/", path)
	if pattern != "GET /dns-query/{ClientID}/edit/" || clientID != "kid" || status != http.StatusOK {
		t.Fatalf("custom suffix route match = (%q, %q, %d), want custom route, kid, 200", pattern, clientID, status)
	}
}

// stage is the messages of one ServeDNS stage that ran to its end.
func stage(name string, inner ...string) (msgs []string) {
	msgs = append([]string{"started processing " + name}, inner...)

	return append(msgs, "finished processing "+name)
}

// The stages before the upstream one, with the messages logged inside the
// filtering stage.
func beforeUpstream(filtering ...string) (msgs []string) {
	return slices.Concat(
		stage("initial"),
		stage("ddr"),
		stage("dhcp hosts"),
		stage("dhcp addrs"),
		stage("filtering before request", filtering...),
	)
}

// The stages after the upstream one.  The ipset stage has no name in its
// messages.
func afterUpstream(response ...string) (msgs []string) {
	return slices.Concat(
		stage("filtering after response", response...),
		[]string{"started processing", "finished processing"},
		stage("querylog and stats", "client ip for stats and querylog"),
	)
}

// logged returns the names in the query log, in order.
func logged(t *testing.T, raw string) (names []string) {
	t.Helper()

	for line := range strings.Lines(raw) {
		var e struct{ QH string }
		if err := json.Unmarshal([]byte(line), &e); err != nil {
			t.Fatalf("decoding query log line: %v", err)
		}
		names = append(names, e.QH)
	}

	return names
}

// outcome is what the client of a step sees.
func outcome(s forwardStep) (res string) {
	switch {
	case s.Dropped:
		return "drop"
	case s.RCode == nil:
		return "none"
	}

	res = dns.RcodeToString[*s.RCode]
	for _, a := range s.Answers {
		f := strings.Fields(a)
		res += " " + f[len(f)-1]
	}

	return res
}

func TestDNSForwardRuntimeCases(t *testing.T) {
	var rows []forwardOut
	for _, row := range golden.Run(t) {
		var o forwardOut
		if err := json.Unmarshal(row.OK, &o); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, o)
	}

	wantOutcomes := [][]string{{
		"NOERROR 192.0.2.1", "NOERROR 0.0.0.0", "NOERROR 0.0.0.0", "NOERROR 10.0.0.50",
		"NOERROR laptop.lan.", "NOERROR 64:ff9b::c000:209", "NOERROR dohpath=\"/dns-query{?dns}\"",
		"NOTIMP", "drop", "REFUSED",
	}, {
		"NOERROR", "NXDOMAIN", "NXDOMAIN", "NOERROR 192.0.2.1", "NOERROR dohpath=\"/dns-query{?dns}\"",
	}, {
		"NOERROR 192.0.2.201", "NOERROR 192.0.2.7", "NOERROR 192.0.2.201", "NOERROR 192.0.2.201",
		"REFUSED", "REFUSED", "drop", "REFUSED", "drop", "drop",
	}, {
		"NOERROR 192.0.2.1", "NOERROR 0.0.0.0", "NOERROR", "NXDOMAIN", "SERVFAIL",
	}, {
		"NOERROR 0.0.0.0", "NOERROR 192.0.2.11", "NOERROR 0.0.0.0", "NOERROR 192.0.2.44",
		"NOERROR 192.0.2.77", "NOERROR 0.0.0.0",
	}, {
		"NOERROR 0.0.0.0", "NOERROR ::",
	}, {
		"NXDOMAIN",
	}, {
		"REFUSED",
	}, {
		"NOERROR 0.0.0.0", "NOERROR ::",
	}, {
		"NOERROR 198.51.100.123", "NOERROR 2001:db8::123",
	}, {
		"NOERROR 192.0.2.1", "REFUSED", "drop",
	}}
	wantLogged := [][]string{
		{"ok.test", "blocked.test", "alias.bad.test", "laptop.lan", "50.0.0.10.in-addr.arpa", "v4only.test"},
		{"ok.test"},
		{"child.test", "child.test", "child.test", "child.test"},
		{"ok.test", "blocked.test"},
		{"by-client.test", "by-client.test", "by-tag.test", "hosts-rule.test", "rewrite-rule.test", "user-blocked.test"},
		{"ip-v4.test", "ip-v6.test"},
		{"mode.test"},
		{"mode.test"},
		{"mode.test", "mode.test"},
		{"mode.test", "mode.test"},
		{"ok.test"},
	}
	if len(rows) != len(wantOutcomes) {
		t.Fatalf("got %d DNS-forward cases, want %d", len(rows), len(wantOutcomes))
	}
	for i, row := range rows {
		var got []string
		for j, s := range row.Steps {
			got = append(got, outcome(s))
			// Only the stage-trace case has an upstream failure.
			if (s.Error != "") != (i == 3 && j == 4) {
				t.Fatalf("case %d step %d error = %q", i, j, s.Error)
			}
		}
		if !slices.Equal(got, wantOutcomes[i]) {
			t.Fatalf("case %d outcomes = %q, want %q", i, got, wantOutcomes[i])
		}
		if i == 4 {
			wantReasons := []string{"FilteredBlackList", "NotFilteredNotFound", "FilteredBlackList", "RewriteEtcHosts", "RewriteRule", "FilteredBlackList"}
			for j, want := range wantReasons {
				if got := row.Steps[j].Reason; got != want {
					t.Errorf("client/hosts/rewrite step %d reason = %q, want %q", j, got, want)
				}
			}
		}
		if i == 5 {
			for j, step := range row.Steps {
				if step.Reason != "FilteredBlackList" {
					t.Errorf("answer IP step %d reason = %q, want FilteredBlackList", j, step.Reason)
				}
			}
		}
		if names := logged(t, row.QueryLog); !slices.Equal(names, wantLogged[i]) {
			t.Fatalf("case %d query log = %q, want %q", i, names, wantLogged[i])
		}
	}

	for _, c := range []struct {
		row, step int
		rule      string
	}{{0, 8, "192.0.2.200"}, {0, 9, "192.0.2.200"}, {2, 4, "bad-kid"}, {2, 5, "bad-kid"}, {2, 8, "192.0.2.200"}, {10, 1, ""}, {10, 2, ""}} {
		if s := rows[c.row].Steps[c.step]; !s.BlockedClient || s.BlockedRule != c.rule {
			t.Fatalf("case %d step %d blocked client = %t %q", c.row, c.step, s.BlockedClient, s.BlockedRule)
		}
	}

	full := slices.Concat(beforeUpstream(), stage("upstream"), afterUpstream("checked"))
	filtered := slices.Concat(beforeUpstream("host is filtered"), stage("upstream"), afterUpstream())
	ddr := slices.Concat(stage("initial"), stage("ddr"))
	// An early finish returns from inside the stage, after its deferred
	// "finished" message.
	traces := []struct {
		name      string
		row, step int
		want      []string
	}{
		{"full path", 3, 0, full},
		{"filtered request", 3, 1, filtered},
		{"healthcheck", 3, 2, stage("initial")},
		{"unknown dhcp host", 3, 3, slices.Concat(
			stage("initial"),
			stage("ddr"),
			stage("dhcp hosts", "no dhcp record"),
			stage("dhcp addrs"),
			stage("filtering before request"),
			stage("upstream", "dhcp client hostname was not filtered"),
		)},
		{"upstream error", 3, 4, slices.Concat(beforeUpstream(), stage("upstream"))},
		{"aaaa disabled", 1, 0, stage("initial")},
		{"mozilla canary", 1, 1, stage("initial")},
		{"nonlocal dhcp host", 1, 2, slices.Concat(ddr, stage("dhcp hosts", "requests for dhcp host"))},
		{"ddr", 1, 4, ddr},
		{"blocked response", 0, 2, slices.Concat(beforeUpstream(), stage("upstream"), afterUpstream("checked", "matched by response"))},
	}
	for _, c := range traces {
		if got := rows[c.row].Steps[c.step].Trace; !slices.Equal(got, c.want) {
			t.Errorf("%s trace:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
