package clientoracle_test

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/rust/oracle/runtime/golden"
)

type savedClient struct {
	Name string   `json:"name"`
	IDs  []string `json:"ids"`
}

type settings struct {
	Name     string   `json:"client_name"`
	Services []string `json:"blocked_services"`
	Filter   bool     `json:"filtering"`
	Parental bool     `json:"parental"`
}

type output struct {
	Steps []struct {
		OK  json.RawMessage `json:"ok"`
		Err string          `json:"err"`
	} `json:"steps"`
	Persistent []savedClient `json:"persistent"`
	Runtime    []struct {
		IP     string `json:"ip"`
		Source string `json:"source"`
	} `json:"runtime"`
}

// step decodes the successful result of step i.
func step[T any](t *testing.T, out output, i int) (v T) {
	t.Helper()

	if out.Steps[i].Err != "" {
		t.Fatalf("step %d: %s", i, out.Steps[i].Err)
	}
	if err := json.Unmarshal(out.Steps[i].OK, &v); err != nil {
		t.Fatalf("step %d: %v", i, err)
	}

	return v
}

// found returns the client name of a find step, or "" for no match.
func found(t *testing.T, out output, i int) (name string) {
	t.Helper()

	if c := step[*savedClient](t, out, i); c != nil {
		return c.Name
	}

	return ""
}

func wantErr(t *testing.T, out output, i int, substr string) {
	t.Helper()

	if !strings.Contains(out.Steps[i].Err, substr) {
		t.Fatalf("step %d error = %q, want %q", i, out.Steps[i].Err, substr)
	}
}

func wantSettings(t *testing.T, out output, i int, want settings) {
	t.Helper()

	got := step[settings](t, out, i)
	if got.Name != want.Name || got.Filter != want.Filter || got.Parental != want.Parental || !slices.Equal(got.Services, want.Services) {
		t.Fatalf("step %d settings = %+v, want %+v", i, got, want)
	}
}

func TestClientRuntimeCases(t *testing.T) {
	var out []output
	for _, row := range golden.Run(t) {
		var o output
		if err := json.Unmarshal(row.OK, &o); err != nil {
			t.Fatal(err)
		}
		out = append(out, o)
	}
	if len(out) != 5 {
		t.Fatalf("got %d client cases, want 5", len(out))
	}

	// Add, update, find, and remove.
	m := out[0]
	if got := found(t, m, 0); got != "kid-tablet" {
		t.Fatalf("find by ClientID = %q", got)
	}
	wantSettings(t, m, 1, settings{Name: "kid-tablet", Filter: true, Parental: true, Services: []string{"youtube"}})
	wantErr(t, m, 2, `same IP "192.0.2.10"`)
	if !step[bool](t, m, 3) {
		t.Fatal("update failed")
	}
	if got := found(t, m, 4); got != "" {
		t.Fatalf("old IP still finds %q after update", got)
	}
	if got := step[savedClient](t, m, 5); got.Name != "kid-updated" || !slices.Equal(got.IDs, []string{"192.0.2.11", "kid-new-id"}) {
		t.Fatalf("updated client = %+v", got)
	}
	if !step[bool](t, m, 6) {
		t.Fatal("remove failed")
	}
	if got := found(t, m, 7) + found(t, m, 8); got != "" || len(m.Persistent) != 0 {
		t.Fatalf("client survived removal: %q, %+v", got, m.Persistent)
	}

	// The DHCP lease MAC selects a persistent client; the ARP MAC does not.
	d := out[1]
	if got := found(t, d, 0); got != "mac-laptop" {
		t.Fatalf("find_loose by DHCP MAC = %q", got)
	}
	if got := found(t, d, 1); got != "" {
		t.Fatalf("find_loose by ARP MAC = %q", got)
	}
	wantSettings(t, d, 2, settings{Name: "mac-laptop", Parental: true, Services: []string{"youtube"}})
	wantSettings(t, d, 3, settings{Filter: true})
	if got := found(t, d, 4); got != "mac-laptop" {
		t.Fatalf("find by DHCP MAC = %q", got)
	}
	if len(d.Runtime) != 2 || d.Runtime[0].Source != "DHCP" || d.Runtime[1].Source != "ARP" {
		t.Fatalf("runtime sources = %+v", d.Runtime)
	}
	type whois struct {
		Info struct {
			Orgname string `json:"orgname"`
		} `json:"info"`
		Dialed []string `json:"dialed"`
	}
	if got := step[whois](t, d, 5); got.Info.Orgname != "Example Networks" || !slices.Equal(got.Dialed, []string{"stub.whois.test:43"}) {
		t.Fatalf("WHOIS = %+v", got)
	}

	wantErr(t, out[2], 0, "same subnet")
	if got := found(t, out[2], 1); got != "office-range" {
		t.Fatalf("find in subnet = %q", got)
	}

	if got := step[whois](t, out[3], 0); got.Info.Orgname != "Redirected Registry" || !slices.Equal(got.Dialed, []string{"stub.whois.test:43", "whois.stub.test:43"}) {
		t.Fatalf("WHOIS redirect = %+v", got)
	}

	// Subnet-only clients are filtered too, the longest prefix first.
	c := out[4]
	if got := found(t, c, 0); got != "kids-net" {
		t.Fatalf("find in subnet = %q", got)
	}
	wantSettings(t, c, 1, settings{Name: "kids-net", Filter: true, Parental: true})
	wantSettings(t, c, 2, settings{Name: "adults-half", Filter: true})
	wantSettings(t, c, 3, settings{Filter: true})
}
