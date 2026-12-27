// Command runtime is the differential Go oracle for runtime subsystems covered
// by Scopes 7-10: filtering, client, querylog, stats, and dnsforward.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"
)

type request struct {
	Op string `json:"op"`

	FilterCheck *filterCheckReq `json:"filter_check,omitempty"`
	Client      *clientReq      `json:"client,omitempty"`
	QueryLog    *queryLogReq    `json:"querylog,omitempty"`
	Stats       *statsReq       `json:"stats,omitempty"`
	DNSForward  *dnsForwardReq  `json:"dnsforward,omitempty"`
}

type answer struct {
	OK  *any   `json:"ok,omitempty"`
	Err string `json:"err,omitempty"`
}

var discardLogger = slog.New(slog.DiscardHandler)

func outcome(v any, err error) (res answer) {
	if err != nil {
		return answer{Err: err.Error()}
	}

	return answer{OK: &v}
}

func dispatch(ctx context.Context, req request) (v any, err error) {
	switch req.Op {
	case "filter_check":
		if req.FilterCheck == nil {
			return nil, fmt.Errorf("missing filter_check payload")
		}

		return runFilterCheck(ctx, *req.FilterCheck)
	case "client_script":
		if req.Client == nil {
			return nil, fmt.Errorf("missing client payload")
		}

		return runClientScript(ctx, *req.Client)
	case "querylog_script":
		if req.QueryLog == nil {
			return nil, fmt.Errorf("missing querylog payload")
		}

		return runQueryLogScript(ctx, *req.QueryLog)
	case "stats_script":
		if req.Stats == nil {
			return nil, fmt.Errorf("missing stats payload")
		}

		return runStatsScript(*req.Stats)
	case "dnsforward_script":
		if req.DNSForward == nil {
			return nil, fmt.Errorf("missing dnsforward payload")
		}

		return runDNSForwardScript(ctx, *req.DNSForward)
	default:
		return nil, fmt.Errorf("unknown runtime oracle op %q", req.Op)
	}
}

func run(ctx context.Context, in io.Reader, out io.Writer) (err error) {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 64<<10), 32<<20)
	enc := json.NewEncoder(out)
	for sc.Scan() {
		line := sc.Bytes()
		if len(line) == 0 {
			continue
		}

		var req request
		var res answer
		if err = json.Unmarshal(line, &req); err != nil {
			res = answer{Err: err.Error()}
		} else {
			res = outcome(dispatch(ctx, req))
		}
		if err = enc.Encode(res); err != nil {
			return err
		}
	}

	return sc.Err()
}

func main() {
	// Times printed from Unix values use the local zone.
	time.Local = time.UTC

	if err := run(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
