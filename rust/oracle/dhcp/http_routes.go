package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/dhcpd"
	"github.com/AdguardTeam/golibs/osutil/executil"
)

type httpCall struct {
	Method string `json:"method"`
	Path   string `json:"path"`
	Body   string `json:"body"`
}

type httpRoute struct {
	Method string `json:"method"`
	Path   string `json:"path"`
}

type httpReply struct {
	Status int    `json:"status"`
	Body   string `json:"body"`
	// File is leases.json as written by the server after the call, nil if it
	// does not exist.
	File *string `json:"file"`
}

type httpResult struct {
	Routes []httpRoute `json:"routes"`
	Calls  []httpReply `json:"calls,omitempty"`
}

type httpRegistrar struct {
	mux    *http.ServeMux
	routes []httpRoute
}

var _ aghhttp.Registrar = (*httpRegistrar)(nil)

func (r *httpRegistrar) Register(method, path string, h http.HandlerFunc) {
	r.routes = append(r.routes, httpRoute{Method: method, Path: path})
	r.mux.HandleFunc(method+" "+path, h)
}

func executeHTTP(ctx context.Context, req request, dir string) (result httpResult, err error) {
	mux := http.NewServeMux()
	reg := &httpRegistrar{mux: mux}
	_, err = dhcpd.Create(ctx, &dhcpd.ServerConfig{
		Logger:             slog.New(slog.DiscardHandler),
		CommandConstructor: executil.EmptyCommandConstructor{},
		ConfModifier:       agh.EmptyConfigModifier{},
		HTTPReg:            reg,
		DataDir:            dir,
		Conf4: dhcpd.V4ServerConf{
			GatewayIP:  netip.MustParseAddr("192.0.2.1"),
			SubnetMask: netip.MustParseAddr("255.255.255.0"),
			RangeStart: netip.MustParseAddr("192.0.2.100"),
			RangeEnd:   netip.MustParseAddr("192.0.2.200"),
		},
	})
	if err != nil {
		return result, err
	}

	slices.SortFunc(reg.routes, func(a, b httpRoute) int {
		if a.Path != b.Path {
			return strings.Compare(a.Path, b.Path)
		}

		return strings.Compare(a.Method, b.Method)
	})
	result.Routes = reg.routes
	if req.Op == "http_routes" {
		return result, nil
	}

	result.Calls = make([]httpReply, 0, len(req.Calls))
	for _, call := range req.Calls {
		r := httptest.NewRequest(call.Method, call.Path, strings.NewReader(call.Body))
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		reply := httpReply{Status: w.Code, Body: w.Body.String()}
		data, readErr := os.ReadFile(filepath.Join(dir, fileName))
		switch {
		case readErr == nil:
			file := string(data)
			reply.File = &file
		case !errors.Is(readErr, os.ErrNotExist):
			return result, readErr
		}
		result.Calls = append(result.Calls, reply)
	}

	return result, nil
}
