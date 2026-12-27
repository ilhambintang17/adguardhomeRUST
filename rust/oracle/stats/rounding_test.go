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

func TestAverageTimeRoundingOracle(t *testing.T) {
	t.Parallel()

	routes := make(routeRegistry)
	s, err := stats.New(stats.Config{
		Logger:            slogutil.NewDiscardLogger(),
		ShouldCountClient: func([]string) bool { return true },
		Filename:          filepath.Join(t.TempDir(), "stats.db"),
		Limit:             24 * time.Hour,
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
	s.Update(&stats.Entry{
		Domain:         "rounding.example",
		Client:         "192.0.2.3",
		Result:         stats.RNotFiltered,
		ProcessingTime: 10 * time.Microsecond,
	})

	rec := httptest.NewRecorder()
	routes["/control/stats"].ServeHTTP(
		rec,
		httptest.NewRequest(http.MethodGet, "/control/stats", nil),
	)
	if rec.Code != http.StatusOK {
		t.Fatalf("stats status = %d, want %d", rec.Code, http.StatusOK)
	}
	var got stats.StatsResp
	if err := json.Unmarshal(rec.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	want := float64(10) * 1e-6
	if got.AvgProcessingTime != want {
		t.Fatalf("avg_processing_time = %.17g, want %.17g", got.AvgProcessingTime, want)
	}
}
