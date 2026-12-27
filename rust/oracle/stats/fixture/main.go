package main

import (
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/stats"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

type routeRegistry map[string]http.HandlerFunc

func (r routeRegistry) Register(_ string, path string, handler http.HandlerFunc) {
	r[path] = handler
}

func main() {
	if len(os.Args) != 2 {
		fmt.Fprintln(os.Stderr, "usage: go run ./rust/oracle/stats/fixture <stats.db>")
		os.Exit(2)
	}

	filename := filepath.Clean(os.Args[1])
	if err := os.Remove(filename); err != nil && !errors.Is(err, os.ErrNotExist) {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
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
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	s.Start()
	s.Update(&stats.Entry{
		Domain:         "go-written.example",
		Client:         "192.0.2.77",
		Result:         stats.RFiltered,
		ProcessingTime: 12 * time.Millisecond,
	})
	if err := s.Close(); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
