package main

import (
	"context"
	"errors"
	"io/fs"
	"net/netip"
	"sort"
	"testing/fstest"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghnet"
	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/golibs/hostsfile"
)

type localHostsWatcher struct {
	events chan aghos.Event
	addErr error
	added  []string
}

func newLocalHostsWatcher(addErr error) *localHostsWatcher {
	return &localHostsWatcher{events: make(chan aghos.Event, 1), addErr: addErr}
}

func (*localHostsWatcher) Start(context.Context) error { return nil }

func (w *localHostsWatcher) Shutdown(context.Context) error {
	close(w.events)
	return nil
}

func (w *localHostsWatcher) Events() <-chan aghos.Event { return w.events }

func (w *localHostsWatcher) Add(name string) error {
	if w.addErr != nil {
		return w.addErr
	}
	w.added = append(w.added, name)
	return nil
}

func (*localHostsWatcher) Remove(string) error { return nil }

type statErrorFS struct{ err error }

func (f statErrorFS) Open(string) (fs.File, error) { return nil, f.err }

func (f statErrorFS) Stat(string) (fs.FileInfo, error) { return nil, f.err }

type hostsReadOnly interface {
	ByAddr(netip.Addr) []string
	ByName(string) []netip.Addr
}

func hostsSnapshot(storage hostsReadOnly) map[string]any {
	byName := map[string][]string{}
	for _, name := range []string{"localhost", "file1.test", "file2.test", "file3.test", "hostname", "alias"} {
		var addrs []string
		for _, addr := range storage.ByName(name) {
			addrs = append(addrs, addr.String())
		}
		sort.Strings(addrs)
		byName[name] = addrs
	}

	byAddr := map[string][]string{}
	for _, text := range []string{"127.0.0.1", "192.0.2.2", "198.51.100.3", "1.2.3.4"} {
		addr := netip.MustParseAddr(text)
		names := storage.ByAddr(addr)
		sort.Strings(names)
		byAddr[text] = names
	}

	return map[string]any{"by_addr": byAddr, "by_name": byName}
}

func readHostsUpdate(ch <-chan *hostsfile.DefaultStorage) (storage *hostsfile.DefaultStorage, err error) {
	select {
	case storage, ok := <-ch:
		if !ok {
			return nil, errors.New("hosts update channel closed")
		}
		return storage, nil
	case <-time.After(time.Second):
		return nil, errors.New("timed out waiting for hosts update")
	}
}

func hostsContainerResult(fsys fs.FS, watcher *localHostsWatcher, paths ...string) (map[string]any, error) {
	container, err := aghnet.NewHostsContainer(context.Background(), discardLogger, fsys, watcher, paths...)
	result := map[string]any{"error": "", "has_update": false, "watch_count": len(watcher.added)}
	if err != nil {
		result["error"] = err.Error()
		return result, nil
	}
	defer func() { _ = container.Close() }()
	storage, err := readHostsUpdate(container.Upd())
	if err != nil {
		return nil, err
	}
	result["has_update"] = storage != nil
	result["snapshot"] = hostsSnapshot(storage)
	result["watch_count"] = len(watcher.added)

	return result, nil
}

func panicObserved(f func()) (panicked bool) {
	defer func() { panicked = recover() != nil }()
	f()

	return false
}

func runHostsLocalCases() (any, error) {
	const base = "dir/file1"
	baseFS := fstest.MapFS{
		base: &fstest.MapFile{Data: []byte("127.0.0.1 localhost\n")},
	}

	newContainer := map[string]any{}
	for name, paths := range map[string][]string{
		"one_file":          {base},
		"no_files":          {},
		"non_existent_file": {"dir/file2"},
		"whole_dir":         {"dir"},
	} {
		result, err := hostsContainerResult(baseFS, newLocalHostsWatcher(nil), paths...)
		if err != nil {
			return nil, err
		}
		newContainer[name] = result
	}

	failedWatcher := newLocalHostsWatcher(errors.New("error"))
	failedAdd, err := hostsContainerResult(baseFS, failedWatcher, base)
	if err != nil {
		return nil, err
	}
	newContainer["err_watcher"] = failedAdd
	newContainer["nil_fs_panics"] = panicObserved(func() {
		_, _ = aghnet.NewHostsContainer(context.Background(), discardLogger, nil, newLocalHostsWatcher(nil), base)
	})
	newContainer["nil_watcher_panics"] = panicObserved(func() {
		_, _ = aghnet.NewHostsContainer(context.Background(), discardLogger, baseFS, nil, base)
	})

	pathFS := fstest.MapFS{
		"dir_0/file_1":       &fstest.MapFile{Data: []byte("127.0.0.1 file1.test\n")},
		"dir_0/file_2":       &fstest.MapFile{Data: []byte("192.0.2.2 file2.test\n")},
		"dir_0/dir_1/file_3": &fstest.MapFile{Data: []byte("198.51.100.3 file3.test\n")},
	}
	pathCases := map[string][]string{
		"no_paths":      nil,
		"single_file":   {"dir_0/file_1"},
		"several_files": {"dir_0/file_1", "dir_0/file_2"},
		"whole_dir":     {"dir_0"},
		"file_and_dir":  {"dir_0/file_1", "dir_0/dir_1"},
		"non_existing":  {"dir_0/file_3"},
	}
	pathResults := map[string]any{}
	for name, paths := range pathCases {
		result, err := hostsContainerResult(pathFS, newLocalHostsWatcher(nil), paths...)
		if err != nil {
			return nil, err
		}
		pathResults[name] = result
	}
	badFS := statErrorFS{err: errors.New("bad file")}
	badFile, err := hostsContainerResult(badFS, newLocalHostsWatcher(nil), "")
	if err != nil {
		return nil, err
	}
	pathResults["bad_file"] = badFile

	refreshFS := fstest.MapFS{
		"dir/file1": &fstest.MapFile{Data: []byte("127.0.0.1 hostname\n")},
	}
	watcher := newLocalHostsWatcher(nil)
	container, err := aghnet.NewHostsContainer(context.Background(), discardLogger, refreshFS, watcher, "dir")
	if err != nil {
		return nil, err
	}
	refresh := []any{}
	initial, err := readHostsUpdate(container.Upd())
	if err != nil {
		_ = container.Close()
		return nil, err
	}
	refresh = append(refresh, hostsSnapshot(initial))
	refreshFS["dir/file2"] = &fstest.MapFile{Data: []byte("1.2.3.4 alias\n")}
	watcher.events <- struct{}{}
	second, err := readHostsUpdate(container.Upd())
	if err != nil {
		_ = container.Close()
		return nil, err
	}
	refresh = append(refresh, hostsSnapshot(second))
	refreshFS["dir/file1"] = &fstest.MapFile{Data: []byte("127.0.0.1 alias\n")}
	watcher.events <- struct{}{}
	third, err := readHostsUpdate(container.Upd())
	if err != nil {
		_ = container.Close()
		return nil, err
	}
	refresh = append(refresh, hostsSnapshot(third))
	refreshFS["dir/file2"] = &fstest.MapFile{Data: []byte("127.0.0.1 hostname\n")}
	watcher.events <- struct{}{}
	fourth, err := readHostsUpdate(container.Upd())
	if err != nil {
		_ = container.Close()
		return nil, err
	}
	refresh = append(refresh, hostsSnapshot(fourth))
	if err = container.Close(); err != nil {
		return nil, err
	}

	return map[string]any{
		"new_container": newContainer,
		"path_patterns": pathResults,
		"refresh":       refresh,
	}, nil
}
