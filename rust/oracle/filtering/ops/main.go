// Command ops is the oracle of the operations of agh-filtering on filter lists
// and settings.  It runs a real filtering.DNSFilter with its HTTP handlers and a
// loopback server of rule lists.  The input is JSON lines, one request each:
//
//	{"serve": "/path", "status": 200, "content": "..."}
//	{"method": "POST", "path": "/control/…", "body": "…"}
//
// The first output line is the base URL of the list server.  Each request is
// answered with {"status": n, "body": "…"}.
//
// Its only argument is a directory: the data directory is its "data"
// subdirectory, and local rule lists are its "local" subdirectory.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"io"
	"log"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering"
	"github.com/AdguardTeam/AdGuardHome/internal/filtering/safesearch"
	"github.com/AdguardTeam/AdGuardHome/internal/schedule"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
)

type request struct {
	Serve   string `json:"serve"`
	Content string `json:"content"`
	Status  int    `json:"status"`

	Method string `json:"method"`
	Path   string `json:"path"`
	Body   string `json:"body"`
}

type response struct {
	Body   string `json:"body"`
	Status int    `json:"status"`
}

type registrar map[string]http.HandlerFunc

func (r registrar) Register(method, path string, h http.HandlerFunc) {
	r[method+" "+path] = h
}

type page struct {
	content string
	status  int
}

func main() {
	logger := slogutil.NewDiscardLogger()
	dir := os.Args[1]

	mu := &sync.Mutex{}
	pages := map[string]page{}
	listener, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		log.Fatal(err)
	}
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()

		p, ok := pages[r.URL.Path]
		if !ok {
			p = page{status: http.StatusNotFound}
		}

		w.WriteHeader(p.status)
		_, _ = io.WriteString(w, p.content)
	}))
	srv.Listener = listener
	srv.Start()
	defer srv.Close()

	ssConf := filtering.SafeSearchConfig{}
	ss, err := safesearch.NewDefault(context.Background(), &safesearch.DefaultConfig{
		Logger:         logger,
		ServicesConfig: &ssConf,
		CacheSize:      4096,
		CacheTTL:       time.Minute,
	})
	if err != nil {
		log.Fatal(err)
	}

	filtering.InitModule(context.Background(), logger)

	handlers := registrar{}
	d, err := filtering.New(&filtering.Config{
		Logger:            logger,
		HTTPClient:        srv.Client(),
		HTTPReg:           handlers,
		ConfModifier:      agh.EmptyConfigModifier{},
		DataDir:           filepath.Join(dir, "data"),
		UserRules:         []string{},
		SafeFSPatterns:    []string{filepath.Join(dir, "local", "*")},
		MaxHTTPSize:       4096,
		FilteringEnabled:  true,
		ProtectionEnabled: true,
		SafeSearch:        ss,
		SafeSearchConf:    ssConf,
		BlockedServices: &filtering.BlockedServices{
			Schedule: schedule.EmptyWeekly(),
		},
		ApplyClientFiltering: func(string, netip.Addr, *filtering.Settings) {},
	}, nil)
	if err != nil {
		log.Fatal(err)
	}

	d.Start()
	d.EnableFilters(false)

	out := json.NewEncoder(os.Stdout)
	err = out.Encode(srv.URL)
	if err != nil {
		log.Fatal(err)
	}

	in := bufio.NewReader(os.Stdin)
	for {
		line, rErr := in.ReadString('\n')
		if rErr != nil {
			return
		}

		req := &request{}
		err = json.Unmarshal([]byte(line), req)
		if err != nil {
			log.Fatal(err)
		}

		resp := &response{}
		if req.Serve != "" {
			mu.Lock()
			pages[req.Serve] = page{content: req.Content, status: req.Status}
			mu.Unlock()
		} else {
			h, ok := handlers[req.Method+" "+req.Path[:strings.IndexAny(req.Path+"?", "?")]]
			if !ok {
				log.Fatalf("no handler for %s %s", req.Method, req.Path)
			}

			w := httptest.NewRecorder()
			h(w, httptest.NewRequest(req.Method, req.Path, strings.NewReader(req.Body)))
			resp.Status, resp.Body = w.Code, w.Body.String()

			if req.Method != http.MethodGet {
				// Let the updates loop take the queued lists, then build the
				// engines here so that the next request sees them.
				time.Sleep(20 * time.Millisecond)
				d.EnableFilters(false)
			}
		}

		err = out.Encode(resp)
		if err != nil {
			log.Fatal(err)
		}
	}
}
