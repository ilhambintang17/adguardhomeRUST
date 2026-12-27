package filteringoracle_test

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync/atomic"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/filtering/rulelist"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/urlfilter"
	"github.com/AdguardTeam/urlfilter/rules"
	"github.com/miekg/dns"
)

// TestEngineRefreshReplacesRulesOracle exercises a real rule-list refresh with
// a loopback-only HTTP stub and checks both the old and new snapshot.
func TestEngineRefreshReplacesRulesOracle(t *testing.T) {
	t.Parallel()

	var ruleText atomic.Value
	ruleText.Store("||first.example^\n")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, ruleText.Load().(string))
	}))
	defer srv.Close()

	u, err := url.Parse(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	f, err := rulelist.NewFilter(&rulelist.FilterConfig{
		URL:         u,
		UID:         rulelist.NewUID(),
		URLFilterID: rules.ListID(701),
		Enabled:     true,
	})
	if err != nil {
		t.Fatal(err)
	}
	eng := rulelist.NewEngine(&rulelist.EngineConfig{
		Logger:  slogutil.NewDiscardLogger(),
		Name:    "oracle-refresh",
		Filters: []*rulelist.Filter{f},
	})
	t.Cleanup(func() {
		if err := eng.Close(); err != nil {
			t.Errorf("closing engine: %v", err)
		}
	})

	refresh := func() {
		t.Helper()
		err := eng.Refresh(
			context.Background(),
			make([]byte, rulelist.DefaultRuleBufSize),
			srv.Client(),
			t.TempDir(),
			rulelist.DefaultMaxRuleListSize,
		)
		if err != nil {
			t.Fatalf("refreshing engine: %v", err)
		}
	}
	matched := func(host string) bool {
		t.Helper()
		_, ok := eng.FilterRequest(&urlfilter.DNSRequest{
			Hostname: host,
			DNSType:  dns.TypeA,
		})
		return ok
	}

	refresh()
	if !matched("first.example") || matched("second.example") {
		t.Fatal("initial list did not match the first rule only")
	}

	ruleText.Store("||second.example^\n")
	refresh()
	if matched("first.example") || !matched("second.example") {
		t.Fatal("refreshed list did not replace the first rule with the second")
	}
}
