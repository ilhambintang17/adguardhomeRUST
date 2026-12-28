package home

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/AdguardTeam/AdGuardHome/internal/updater"
	"github.com/stretchr/testify/require"
)

type scope12OracleRegistrar struct {
	mux *http.ServeMux
}

func (r *scope12OracleRegistrar) Register(method, path string, handler http.HandlerFunc) {
	r.mux.Handle(method+" "+path, handler)
}

func TestScope12OracleUpdateDisabled(t *testing.T) {
	workDir := t.TempDir()
	confPath := filepath.Join(workDir, "AdGuardHome.yaml")
	wantConfig := []byte("test config remains untouched\n")
	require.NoError(t, os.WriteFile(confPath, wantConfig, 0o600))

	mux := http.NewServeMux()
	web := newTestWeb(t, &webConfig{
		confPath: confPath,
		httpReg:  &scope12OracleRegistrar{mux: mux},
		mux:      mux,
		updater: updater.NewUpdater(&updater.Config{
			Logger:          testLogger,
			VersionCheckURL: &url.URL{Scheme: "http", Host: "127.0.0.1:53000"},
			WorkDir:         workDir,
			ConfName:        confPath,
		}),
		workDir: workDir,
	})
	require.Empty(t, web.updater.NewVersion())

	req := httptest.NewRequest(http.MethodPost, "/control/update", strings.NewReader("{}"))
	resp := httptest.NewRecorder()
	mux.ServeHTTP(resp, req)

	require.Equal(t, http.StatusBadRequest, resp.Code)
	require.Equal(t, "update request isn't allowed now\n", resp.Body.String())
	require.Equal(t, "text/plain; charset=utf-8", resp.Header().Get("Content-Type"))
	require.Nil(t, web.httpServer, "the disabled update path must not start a restart")
	require.Equal(t, wantConfig, func() []byte {
		got, err := os.ReadFile(confPath)
		require.NoError(t, err)
		return got
	}())
	entries, err := os.ReadDir(workDir)
	require.NoError(t, err)
	require.Len(t, entries, 1, "the disabled update path must not create update files")
}

func TestScope12OracleInstallConfigureValidation(t *testing.T) {
	storeGlobals(t)
	wantBindAddr := config.HTTPConfig.Address

	mux := http.NewServeMux()
	web := newTestWeb(t, &webConfig{isFirstRun: true, mux: mux})
	req := httptest.NewRequest(
		http.MethodPost,
		"/control/install/configure",
		strings.NewReader("{}"),
	)
	req.Header.Set("Content-Type", "application/json")
	resp := httptest.NewRecorder()
	mux.ServeHTTP(resp, req)

	require.Equal(t, http.StatusBadRequest, resp.Code)
	require.Equal(t, "ports cannot be 0\n", resp.Body.String())
	require.True(t, web.isFirstRun.Load(), "validation failure must keep first-run mode")
	require.Equal(t, wantBindAddr, config.HTTPConfig.Address)

	wrongMethod := httptest.NewRecorder()
	mux.ServeHTTP(wrongMethod, httptest.NewRequest(http.MethodGet, "/control/install/configure", nil))
	require.Equal(t, http.StatusMethodNotAllowed, wrongMethod.Code)
	require.Equal(t, "only method POST is allowed\n", wrongMethod.Body.String())
	require.True(t, web.isFirstRun.Load())
}
