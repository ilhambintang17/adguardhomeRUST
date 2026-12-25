// Command ageddata writes a multi-day Go-generated stats.db and rotated
// querylog.json / querylog.json.1 fixture into -out for expiry and rollback
// compatibility checks.
package main

import (
	"encoding/binary"
	"flag"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

func main() {
	outDir := flag.String("out", "", "data directory (will contain stats.db, querylog.json, querylog.json.1)")
	flag.Parse()
	if *outDir == "" {
		panic("-out is required")
	}
	must(os.MkdirAll(*outDir, 0o755))

	now := time.Now().UTC()
	nowHour := uint32(now.Unix() / 3600)
	// Generate units at -10d, -3d, -12h, -2h, and current hour.
	hours := []uint32{nowHour - 240, nowHour - 72, nowHour - 12, nowHour - 2, nowHour}

	var curID atomic.Uint32
	dbPath := filepath.Join(*outDir, "stats.db")
	_ = os.Remove(dbPath)

	for idx, h := range hours {
		curID.Store(h)
		s, err := stats.New(stats.Config{
			Logger:            slogutil.NewDiscardLogger(),
			UnitID:            curID.Load,
			ConfigModifier:    agh.EmptyConfigModifier{},
			ShouldCountClient: func([]string) bool { return true },
			HTTPReg:           aghhttp.EmptyRegistrar{},
			Filename:          dbPath,
			Limit:             90 * 24 * time.Hour,
			Enabled:           true,
		})
		must(err)
		s.Update(&stats.Entry{
			Domain:         fmt.Sprintf("aged-%d.example.org", idx),
			Client:         fmt.Sprintf("192.0.2.%d", idx+10),
			Result:         stats.Result(idx%2 + 1), // RNotFiltered / RFiltered
			ProcessingTime: time.Duration(idx+1) * time.Millisecond,
		})
		must(s.Close())
	}

	writeQLog(filepath.Join(*outDir, "querylog.json.1"), now.Add(-72*time.Hour), 20)
	writeQLog(filepath.Join(*outDir, "querylog.json"), now.Add(-2*time.Hour), 20)
}

func writeQLog(path string, start time.Time, count int) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	must(err)
	defer func() { _ = f.Close() }()

	const ans = `"AAAAAAABAAEAAAAAB2V4YW1wbGUDb3JnAAABAAEHZXhhbXBsZQNvcmcAAAEAAQAAAAAABAECAwQ="`
	const format = `{"IP":%q,"T":%q,"QH":"aged-%d.example.org","QT":"A","QC":"IN","Answer":` + ans + `,"Result":{},"Elapsed":1000000,"Upstream":"127.0.0.1:53"}` + "\n"

	for i := range count {
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, 0xc0000201+uint32(i))
		ts := start.Add(time.Duration(i) * time.Minute)
		_, err = fmt.Fprintf(f, format, ip, ts.Format(time.RFC3339Nano), i)
		must(err)
	}
}

func must(err error) {
	if err != nil {
		fmt.Fprintln(os.Stderr, "ageddata:", err)
		os.Exit(1)
	}
}
