package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/miekg/dns"
)

type upstreamStatIn struct {
	Address    string `json:"address"`
	DurationMs int64  `json:"duration_ms"`
	Cached     bool   `json:"cached,omitempty"`
	Error      string `json:"error,omitempty"`
}

// unitClock is the unit ID source of one stats_script.
type unitClock struct {
	mu   sync.Mutex
	id   uint32
	seen int
}

func (c *unitClock) get() uint32 {
	c.mu.Lock()
	defer c.mu.Unlock()

	c.seen++

	return c.id
}

// rotate moves the clock to id and waits until the real periodic flush has
// saved the previous unit.  After New, only that goroutine reads the clock.
// Its first read of the new id starts the flush, so its second read proves the
// flush has returned.
func (c *unitClock) rotate(id uint32) (err error) {
	c.mu.Lock()
	changed := c.id != id
	c.id, c.seen = id, 0
	c.mu.Unlock()

	for deadline := time.Now().Add(10 * time.Second); changed; time.Sleep(10 * time.Millisecond) {
		c.mu.Lock()
		changed = c.seen < 2
		c.mu.Unlock()

		if changed && time.Now().After(deadline) {
			return fmt.Errorf("unit %d was not flushed in time", id)
		}
	}

	return nil
}

type statsStep struct {
	Op         string           `json:"op"`
	UnitID     uint32           `json:"unit_id,omitempty"`
	Domain     string           `json:"domain,omitempty"`
	Client     string           `json:"client,omitempty"`
	Result     int              `json:"result,omitempty"`
	DurationMs int64            `json:"duration_ms,omitempty"`
	Upstreams  []upstreamStatIn `json:"upstreams,omitempty"`
	IDs        []string         `json:"ids,omitempty"`
	Recent     string           `json:"recent,omitempty"`
	TopLimit   uint             `json:"top_limit,omitempty"`
}

type statsReq struct {
	LimitHours uint32      `json:"limit_hours"`
	Enabled    bool        `json:"enabled"`
	Ignored    []string    `json:"ignored,omitempty"`
	IgnoreIDs  []string    `json:"ignore_ids,omitempty"`
	InitialID  uint32      `json:"initial_id,omitempty"`
	DBFile     []byte      `json:"db_file,omitempty"`
	Steps      []statsStep `json:"steps"`
}

type statsOut struct {
	Steps  []answer `json:"steps"`
	DBFile []byte   `json:"db_file,omitempty"`
}

func runStatsScript(req statsReq) (out statsOut, err error) {
	dir, err := os.MkdirTemp("", "agh-runtime-stats-")
	if err != nil {
		return out, err
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); err == nil {
			err = rmErr
		}
	}()

	dbPath := filepath.Join(dir, "stats.db")
	if len(req.DBFile) > 0 {
		if err = os.WriteFile(dbPath, req.DBFile, 0o600); err != nil {
			return out, err
		}
	}

	ign, err := aghnet.NewIgnoreEngine(req.Ignored, len(req.Ignored) > 0)
	if err != nil {
		return out, err
	}
	ignoreSet := make(map[string]struct{}, len(req.IgnoreIDs))
	for _, id := range req.IgnoreIDs {
		ignoreSet[strings.ToLower(id)] = struct{}{}
	}

	clock := &unitClock{id: 500_000}
	if req.InitialID != 0 {
		clock.id = req.InitialID
	}

	limitHours := req.LimitHours
	if limitHours == 0 {
		limitHours = 24
	}
	routes := make(mockRegistrar)
	sCtx, err := stats.New(stats.Config{
		Logger:         discardLogger,
		UnitID:         clock.get,
		ConfigModifier: agh.EmptyConfigModifier{},
		ShouldCountClient: func(ids []string) bool {
			for _, id := range ids {
				if _, ignored := ignoreSet[strings.ToLower(id)]; ignored {
					return false
				}
			}
			return true
		},
		HTTPReg:  routes,
		Ignored:  ign,
		Filename: dbPath,
		Limit:    time.Duration(limitHours) * time.Hour,
		Enabled:  req.Enabled,
	})
	if err != nil {
		return out, err
	}

	sCtx.Start()
	closed := false
	defer func() {
		if !closed {
			_ = sCtx.Close()
		}
	}()

	for _, st := range req.Steps {
		if st.UnitID != 0 {
			if closed {
				out.Steps = append(out.Steps, answer{Err: "unit_id after close"})

				continue
			}
			if err = clock.rotate(st.UnitID); err != nil {
				return out, err
			}
		}
		out.Steps = append(out.Steps, execStatsStep(sCtx, routes, st, &closed))
	}

	if b, rErr := os.ReadFile(dbPath); rErr == nil {
		out.DBFile = b
	}

	return out, nil
}

func execStatsStep(
	sCtx *stats.StatsCtx,
	routes mockRegistrar,
	st statsStep,
	closed *bool,
) answer {
	switch st.Op {
	case "update":
		var ustats []*proxy.UpstreamStatistics
		for _, u := range st.Upstreams {
			var uerr error
			if u.Error != "" {
				uerr = fmt.Errorf("%s", u.Error)
			}
			ustats = append(ustats, &proxy.UpstreamStatistics{
				Address:       u.Address,
				QueryDuration: time.Duration(u.DurationMs) * time.Millisecond,
				IsCached:      u.Cached,
				Error:         uerr,
			})
		}
		sCtx.Update(&stats.Entry{
			Client:         st.Client,
			Domain:         st.Domain,
			Result:         stats.Result(st.Result),
			ProcessingTime: time.Duration(st.DurationMs) * time.Millisecond,
			UpstreamStats:  ustats,
		})
		return outcome(true, nil)
	case "should_count":
		return outcome(sCtx.ShouldCount(st.Domain, dns.TypeA, dns.ClassINET, st.IDs), nil)
	case "top_clients_ip":
		ips := sCtx.TopClientsIP(st.TopLimit)
		strs := make([]string, len(ips))
		for i, ip := range ips {
			strs[i] = ip.String()
		}
		// Set semantics: Go's order for equal counts is random.
		slices.Sort(strs)

		return outcome(strs, nil)
	case "get_stats":
		h := routes[httpRouteKey{method: http.MethodGet, path: "/control/stats"}]
		if h == nil {
			return answer{Err: "stats route not registered"}
		}
		u := "/control/stats"
		if st.Recent != "" {
			u += "?recent=" + st.Recent
		}
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodGet, u, nil))
		body, _ := io.ReadAll(rec.Result().Body)
		if rec.Code != http.StatusOK {
			return answer{Err: fmt.Sprintf("status %d: %s", rec.Code, strings.TrimSpace(string(body)))}
		}
		var resp stats.StatsResp
		if err := json.NewDecoder(bytes.NewReader(body)).Decode(&resp); err != nil {
			return answer{Err: err.Error()}
		}
		sortStatsTops(&resp)

		return outcome(resp, nil)
	case "reset":
		h := routes[httpRouteKey{method: http.MethodPost, path: "/control/stats_reset"}]
		if h == nil {
			return answer{Err: "stats reset route not registered"}
		}
		rec := httptest.NewRecorder()
		h(rec, httptest.NewRequest(http.MethodPost, "/control/stats_reset", nil))
		return outcome(rec.Code, nil)
	case "close":
		*closed = true
		return outcome(true, sCtx.Close())
	default:
		return answer{Err: fmt.Sprintf("unknown stats step %q", st.Op)}
	}
}
