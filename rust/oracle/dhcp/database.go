package main

import (
	"bytes"
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"log/slog"
	"net/netip"
	"slices"
	"sync"
)

// The dhcpsvc database sorts leases by hostname only, and takes them from a map,
// so the order of leases with equal hostnames is random.  canonicalDB orders
// each such run by IP address and changes nothing else.  A port is compared by
// applying the same rule to its file.

type dbFileLease struct {
	Expiry   string     `json:"expires"`
	IP       netip.Addr `json:"ip"`
	Hostname string     `json:"hostname"`
	HWAddr   string     `json:"mac"`
	IsStatic bool       `json:"static"`
}

type dbFile struct {
	Leases  []dbFileLease `json:"leases"`
	Version int           `json:"version"`
}

func encodeDB(f *dbFile) (data []byte, err error) {
	buf := &bytes.Buffer{}
	enc := json.NewEncoder(buf)
	enc.SetIndent("", "  ")
	err = enc.Encode(f)

	return buf.Bytes(), err
}

// canonicalDB normalizes a file written by dhcpsvc.  It fails if re-encoding
// the unchanged contents would not reproduce data, since normalization would
// then hide a difference in format.
func canonicalDB(data []byte) (res []byte, err error) {
	if len(data) == 0 {
		return data, nil
	}

	f := &dbFile{}
	if err = json.Unmarshal(data, f); err != nil {
		return nil, err
	}
	same, err := encodeDB(f)
	if err != nil {
		return nil, err
	} else if !bytes.Equal(same, data) {
		return nil, errors.New("unexpected lease database format")
	}

	// Hostname stays the primary key, so a wrong order between different
	// hostnames remains visible.
	for start := 0; start < len(f.Leases); {
		end := start + 1
		for end < len(f.Leases) && f.Leases[end].Hostname == f.Leases[start].Hostname {
			end++
		}
		slices.SortFunc(f.Leases[start:end], func(a, b dbFileLease) int {
			return cmp.Or(a.IP.Compare(b.IP), cmp.Compare(a.HWAddr, b.HWAddr))
		})
		start = end
	}

	return encodeDB(f)
}

// errorSink collects the error records of the service, including recovered
// panics, so that silence can be told apart from a failure.
type errorSink struct {
	mu    sync.Mutex
	lines []string
}

var _ slog.Handler = (*errorSink)(nil)

func (s *errorSink) Enabled(_ context.Context, l slog.Level) bool { return l >= slog.LevelError }

func (s *errorSink) Handle(_ context.Context, r slog.Record) error {
	msg := r.Message
	r.Attrs(func(a slog.Attr) bool {
		msg += " " + a.String()

		return true
	})
	s.mu.Lock()
	defer s.mu.Unlock()
	s.lines = append(s.lines, msg)

	return nil
}

func (s *errorSink) WithAttrs([]slog.Attr) slog.Handler { return s }

func (s *errorSink) WithGroup(string) slog.Handler { return s }

func (s *errorSink) take() (lines []string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lines, s.lines = s.lines, nil

	return lines
}
