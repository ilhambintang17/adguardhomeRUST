package statsoracle_test

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

func TestStatsPersistenceOracle(t *testing.T) {
	filename := filepath.Join(t.TempDir(), "stats.db")
	newStats := func() (*stats.StatsCtx, routeRegistry) {
		t.Helper()
		routes := make(routeRegistry)
		s, err := stats.New(stats.Config{
			Logger:            slogutil.NewDiscardLogger(),
			ShouldCountClient: func([]string) bool { return true },
			Filename:          filename,
			Limit:             24 * time.Hour,
			Enabled:           true,
			UnitID:            func() uint32 { return 500_000 },
			HTTPReg:           routes,
		})
		if err != nil {
			t.Fatal(err)
		}
		return s, routes
	}

	first, _ := newStats()
	first.Start()
	first.Update(&stats.Entry{Domain: "persisted.example", Client: "192.0.2.1", Result: stats.RNotFiltered})
	if err := first.Close(); err != nil {
		t.Fatal(err)
	}

	second, routes := newStats()
	second.Start()
	defer func() {
		if err := second.Close(); err != nil {
			t.Errorf("closing reopened stats: %v", err)
		}
	}()
	resp := httptest.NewRecorder()
	routes["/control/stats"].ServeHTTP(
		resp,
		httptest.NewRequest(http.MethodGet, "/control/stats", nil),
	)
	if resp.Code != http.StatusOK {
		t.Fatalf("stats status = %d, want %d", resp.Code, http.StatusOK)
	}
	var got stats.StatsResp
	if err := json.Unmarshal(resp.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.NumDNSQueries != 1 {
		t.Fatalf("reopened num_dns_queries = %d, want 1", got.NumDNSQueries)
	}
}
