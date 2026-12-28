package dhcpd

import (
	"context"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/agh"
	"github.com/AdguardTeam/golibs/osutil/executil"
	"github.com/stretchr/testify/require"
)

type scope12OracleRegistrar struct {
	mux *http.ServeMux
}

func (r *scope12OracleRegistrar) Register(method, path string, handler http.HandlerFunc) {
	r.mux.Handle(method+" "+path, handler)
}

func TestScope12OracleDHCPInterfaces(t *testing.T) {
	interfaces, err := net.Interfaces()
	require.NoError(t, err)
	for _, iface := range interfaces {
		require.NotZero(t, iface.Flags&net.FlagLoopback,
			"run this oracle inside a loopback-only network namespace; found %q", iface.Name)
	}

	mux := http.NewServeMux()
	_, err = Create(context.Background(), &ServerConfig{
		Logger:             slog.New(slog.DiscardHandler),
		CommandConstructor: executil.EmptyCommandConstructor{},
		ConfModifier:       agh.EmptyConfigModifier{},
		HTTPReg:            &scope12OracleRegistrar{mux: mux},
		DataDir:            t.TempDir(),
		Conf4: V4ServerConf{
			GatewayIP:  netip.MustParseAddr("192.0.2.1"),
			SubnetMask: netip.MustParseAddr("255.255.255.0"),
			RangeStart: netip.MustParseAddr("192.0.2.100"),
			RangeEnd:   netip.MustParseAddr("192.0.2.200"),
		},
	})
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodGet, "/control/dhcp/interfaces", nil)
	resp := httptest.NewRecorder()
	mux.ServeHTTP(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)
	require.Equal(t, "application/json", resp.Header().Get("Content-Type"))
	require.Equal(t, "{}\n", resp.Body.String())
}
