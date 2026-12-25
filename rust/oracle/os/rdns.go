package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/rdns"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"rdns": runRDNS,
	})
}

type scriptExchanger struct {
	host string
	ttl  time.Duration
	err  error
	hits int
}

func (e *scriptExchanger) Exchange(_ context.Context, _ netip.Addr) (string, time.Duration, error) {
	e.hits++

	return e.host, e.ttl, e.err
}

func runRDNS(a args) (res string, err error) {
	buf := &bytes.Buffer{}
	l := newLegacy(buf, slog.LevelDebug)
	ex := &scriptExchanger{}
	r := rdns.New(&rdns.Config{
		Logger:    l,
		Exchanger: ex,
		CacheSize: int(a.int(0)),
		CacheTTL:  time.Duration(a.int(1)) * time.Millisecond,
	})

	ctx := context.Background()
	sb := &strings.Builder{}
	for i := 2; i < len(a); i += 5 {
		if a.str(i) == "1" {
			for start := time.Now(); !time.Now().After(start); {
			}
		}

		ip := must(netip.ParseAddr(a.str(i + 1)))
		ex.host = a.str(i + 2)
		ex.ttl = time.Duration(a.int(i+3)) * time.Millisecond
		if msg := a.str(i + 4); msg != "" {
			ex.err = errText(msg)
		} else {
			ex.err = nil
		}
		ex.hits = 0

		host, changed := r.Process(ctx, ip)
		_, _ = fmt.Fprintf(sb, "%d %q %v\n", ex.hits, host, changed)
	}

	log := numbersRe.ReplaceAllString(buf.String(), "")

	return sb.String() + log, nil
}
