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

type routeRegistry map[string]http.HandlerFunc

func (r routeRegistry) Register(_ string, path string, h http.HandlerFunc) {
	r[path] = h
}

// TestLargeCountOracle checks the public stats response after a high-volume
// deterministic update stream without any external service.
func TestLargeCountOracle(t *testing.T) {
	t.Parallel()

	routes := make(routeRegistry)
	s, err := stats.New(stats.Config{
		Logger:            slogutil.NewDiscardLogger(),
		ShouldCountClient: func([]string) bool { return true },
		Filename:          filepath.Join(t.TempDir(), "stats.db"),
		Limit:             time.Hour,
		Enabled:           true,
		UnitID:            func() uint32 { return 500_000 },
		HTTPReg:           routes,
	})
	if err != nil {
		t.Fatal(err)
	}
	s.Start()
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Errorf("closing stats: %v", err)
		}
	})

	const updates = 12_000
	for range updates {
		s.Update(&stats.Entry{
			Domain: "bulk.example",
			Client: "192.0.2.1",
			Result: stats.RNotFiltered,
		})
	}

	var got stats.StatsResp
	rec := httptest.NewRecorder()
	routes["/control/stats"].ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodGet, "/control/stats", nil),
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d, want %d", rec.Code, http.StatusOK)
	}
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatalf("decoding stats: %v", err)
	}
	if got.NumDNSQueries != updates {
		t.Fatalf("num_dns_queries = %d, want %d", got.NumDNSQueries, updates)
	}
}
