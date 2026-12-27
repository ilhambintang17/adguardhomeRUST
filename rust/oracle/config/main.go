// Command config compares config migration against the production Go migrator.
package main

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/AdguardTeam/AdGuardHome/internal/configmigrate"
)

type request struct {
	Op               string         `json:"op"`
	Body             []byte         `json:"body"`
	Target           uint           `json:"target"`
	DataDir          string         `json:"data_dir"`
	LegacyNoEtcHosts bool           `json:"legacy_no_etc_hosts"`
	LegacyFiles      bool           `json:"legacy_files"`
	Section          string         `json:"section"`
	DefaultPort      uint16         `json:"default_port"`
	Values           []string       `json:"values"`
	Hosts            []string       `json:"hosts"`
	Enabled          bool           `json:"enabled"`
	DBFile           []byte         `json:"db_file,omitempty"`
	SessionSteps     []sessionStep  `json:"session_steps,omitempty"`
	TLSReload        *tlsReloadIn   `json:"tls_reload,omitempty"`
	TLSValidate      *tlsValidateIn `json:"tls_validate,omitempty"`
	Now              int64          `json:"now_unix,omitempty"`
	RawRecords       []dbRecord     `json:"raw_records,omitempty"`
}

type result struct {
	Body                 []byte   `json:"body"`
	Upgraded             bool     `json:"upgraded"`
	RemainingLegacyFiles []string `json:"remaining_legacy_files"`
}

type answer[T any] struct {
	OK  *T     `json:"ok,omitempty"`
	Err string `json:"err,omitempty"`
}

type response = answer[result]

var legacyFiles = [...]string{"dnsfilter.txt", "Corefile"}

func migrate(ctx context.Context, workDir string, req request) (res response) {
	// A panic of the production code is a result too.
	defer func() {
		if r := recover(); r != nil {
			res = response{Err: fmt.Sprintf("panic: %v", r)}
		}
	}()

	if req.LegacyFiles {
		for _, name := range legacyFiles {
			err := os.WriteFile(filepath.Join(workDir, name), []byte("legacy test file\n"), 0o600)
			if err != nil {
				return response{Err: err.Error()}
			}
		}
	}

	m := configmigrate.New(&configmigrate.Config{
		Logger:           slog.New(slog.DiscardHandler),
		WorkingDir:       workDir,
		DataDir:          req.DataDir,
		LegacyNoEtcHosts: req.LegacyNoEtcHosts,
	})
	body, upgraded, err := m.Migrate(ctx, req.Body, req.Target)
	if err != nil {
		return response{Err: err.Error()}
	}

	remaining := []string{}
	for _, name := range legacyFiles {
		_, err := os.Stat(filepath.Join(workDir, name))
		if err == nil {
			remaining = append(remaining, name)
		} else if !os.IsNotExist(err) {
			return response{Err: err.Error()}
		}
	}

	return response{OK: &result{Body: body, Upgraded: upgraded, RemainingLegacyFiles: remaining}}
}

func handle(ctx context.Context, req request) (res response, err error) {
	dir, err := os.MkdirTemp("", "agh-config-oracle-")
	if err != nil {
		return response{}, err
	}
	defer func() {
		rmErr := os.RemoveAll(dir)
		if err == nil {
			err = rmErr
		}
	}()

	return migrate(ctx, dir, req), nil
}

func run(ctx context.Context, in io.Reader, out io.Writer) (err error) {
	initTLS(ctx)
	lines := bufio.NewScanner(in)
	lines.Buffer(make([]byte, 64<<10), 32<<20)
	enc := json.NewEncoder(out)
	for lines.Scan() {
		var req request
		var res any
		switch decodeErr := json.Unmarshal(lines.Bytes(), &req); {
		case decodeErr != nil:
			res = response{Err: decodeErr.Error()}
		case req.Op == "", req.Op == "migrate":
			res, err = handle(ctx, req)
			if err != nil {
				return err
			}
		default:
			res = inspect(req)
		}
		if err = enc.Encode(res); err != nil {
			return err
		}
	}

	return lines.Err()
}

func main() {
	if runHomeChild() {
		return
	}

	if err := run(context.Background(), os.Stdin, os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, "config oracle:", err)
		os.Exit(1)
	}
}
