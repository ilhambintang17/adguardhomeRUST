package home

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"testing/fstest"
)

// TestFileServerErrorClearsCacheControl records Go's behavior when the
// no-cache middleware has already added Cache-Control before FileServer fails.
func TestFileServerErrorClearsCacheControl(t *testing.T) {
	files := http.FileServer(http.FS(fstest.MapFS{
		"control/file.txt": &fstest.MapFile{Data: []byte("hello")},
	}))
	for _, tc := range []struct {
		name   string
		path   string
		range_ string
		status int
	}{
		{name: "missing file", path: "/control/missing", status: http.StatusNotFound},
		{name: "unsatisfiable range", path: "/control/file.txt", range_: "bytes=99-100", status: http.StatusRequestedRangeNotSatisfiable},
	} {
		t.Run(tc.name, func(t *testing.T) {
			h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate")
				files.ServeHTTP(w, r)
			})
			req := httptest.NewRequest(http.MethodGet, tc.path, nil)
			if tc.range_ != "" {
				req.Header.Set("Range", tc.range_)
			}
			res := httptest.NewRecorder()
			h.ServeHTTP(res, req)

			if res.Code != tc.status {
				t.Fatalf("status = %d; want %d", res.Code, tc.status)
			}
			if got := res.Header().Get("Cache-Control"); got != "" {
				t.Fatalf("Cache-Control = %q; want it cleared on FileServer error", got)
			}
		})
	}
}

func TestHandlerCanOverrideNoCacheHeader(t *testing.T) {
	h := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, proxy-revalidate")
		w.Header().Set("Cache-Control", "private")
	})
	res := httptest.NewRecorder()
	h.ServeHTTP(res, httptest.NewRequest(http.MethodGet, "/control/custom", nil))

	if got := res.Header().Get("Cache-Control"); got != "private" {
		t.Fatalf("Cache-Control = %q; want private", got)
	}
}
