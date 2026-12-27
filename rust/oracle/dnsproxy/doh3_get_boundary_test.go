package main

import (
	"context"
	"encoding/base64"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/AdguardTeam/dnsproxy/proxy"
	"github.com/AdguardTeam/dnsproxy/upstream"
	"github.com/miekg/dns"
	"github.com/quic-go/quic-go/http3"
	"github.com/stretchr/testify/require"
)

// TestDoH3ServerVisibleGETHandlerBoundary verifies that the Go HTTP handler
// receives GET and decodes the RFC 8484 dns query parameter before invoking
// the configured DNS handler. quic-go's H3 client rewrites MethodGet0RTT to
// GET before encoding the request. This stops before QUIC and is not an
// early-data transport test.
func TestDoH3ServerVisibleGETHandlerBoundary(t *testing.T) {
	logger := slog.New(slog.DiscardHandler)
	u, err := upstream.AddressToUpstream("127.0.0.1:9", &upstream.Options{Logger: logger})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, u.Close()) })

	var gotID uint16
	var gotQuestion []dns.Question
	called := false
	p, err := proxy.New(&proxy.Config{
		Logger:         logger,
		UpstreamConfig: &proxy.UpstreamConfig{Upstreams: []upstream.Upstream{u}},
		HTTPConfig:     &proxy.HTTPConfig{InsecureEnabled: true},
		RequestHandler: proxy.HandlerFunc(func(_ context.Context, _ *proxy.Proxy, d *proxy.DNSContext) error {
			called = true
			gotID = d.Req.Id
			gotQuestion = append([]dns.Question(nil), d.Req.Question...)
			return proxy.ErrDrop
		}),
	})
	require.NoError(t, err)

	query := new(dns.Msg).SetQuestion("get.example.test.", dns.TypeA)
	query.Id = 0x4657
	wire, err := query.Pack()
	require.NoError(t, err)
	require.Equal(t, []byte{
		0x46, 0x57, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0,
		3, 'g', 'e', 't', 7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 4, 't', 'e', 's', 't', 0,
		0, 1, 0, 1,
	}, wire)
	require.Equal(t, "GET_0RTT", http3.MethodGet0RTT)

	req := httptest.NewRequest(
		http.MethodGet,
		"/dns-query?dns="+base64.RawURLEncoding.EncodeToString(wire),
		nil,
	)
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	p.ServeHTTP(httptest.NewRecorder(), req)

	require.True(t, called, "GET DNS query did not reach the Go request handler")
	require.Equal(t, query.Id, gotID)
	require.Equal(t, query.Question, gotQuestion)
}
