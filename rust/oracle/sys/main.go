// Command sys is the oracle of the Rust crate agh-sys.  It reads one JSON object
// per line, {"f": "<name>", "a": ["<hex>", ...]}, calls the Go function, and
// writes {"ok": "<hex>"} or {"err": "<hex>"}.
//
// The function "svc" manages services.  It mounts empty file systems over /etc,
// /run, and /usr/sbin, so it only runs in the namespaces of
// "rootlesskit unshare -nm".
//
// Build it with -tags=osusergo -ldflags=-checklinkname=0, since it calls
// unexported functions.
package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"log"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	_ "unsafe"

	"github.com/AdguardTeam/AdGuardHome/internal/ossvc"
	"github.com/AdguardTeam/AdGuardHome/internal/permcheck"
	"github.com/AdguardTeam/AdGuardHome/internal/updater"
	aglog "github.com/AdguardTeam/golibs/log"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"github.com/AdguardTeam/golibs/osutil/executil"
	"github.com/AdguardTeam/golibs/timeutil"
	"github.com/kardianos/service"
)

//go:linkname parseSystemctlShow github.com/AdguardTeam/AdGuardHome/internal/ossvc.parseSystemctlShow
func parseSystemctlShow(output io.Reader) (status service.Status, err error)

//go:linkname getPIDFromFile github.com/AdguardTeam/AdGuardHome/internal/ossvc.getPIDFromFile
func getPIDFromFile(ctx context.Context, l *slog.Logger, pidFile, name string) (pid int, err error)

// numbersRe matches the process and goroutine numbers of the debug level.
var numbersRe = regexp.MustCompile(`(?m)^[0-9]+#[0-9]+ `)

// logBuffer collects the log in the format of AdGuard Home without the time.
type logBuffer struct{ bytes.Buffer }

func newLogger(buf *logBuffer) (l *slog.Logger) {
	aglog.SetOutput(&buf.Buffer)
	aglog.SetFlags(0)
	aglog.SetLevel(aglog.DEBUG)

	return slogutil.New(&slogutil.Config{
		Format:       slogutil.FormatAdGuardLegacy,
		Level:        slog.LevelDebug,
		AddTimestamp: true,
	})
}

// text returns the log without the numbers.
func (b *logBuffer) text() (s string) { return numbersRe.ReplaceAllString(b.String(), "") }

func must[T any](v T, err error) (res T) {
	if err != nil {
		panic(err)
	}

	return v
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// perm builds a tree under the directory a[0] from the entries, which are
// triples of the kind, the relative path, and the mode, after the five paths of
// the check.
func perm(a []string) (res string, err error) {
	base := a[0]
	check(os.MkdirAll(base, 0o700))
	defer removeTree(base)

	var made []string
	for i := 6; i+2 < len(a); i += 3 {
		p := filepath.Join(base, a[i+1])
		if a[i] == "dir" {
			_ = os.MkdirAll(p, 0o700)
		} else {
			_ = os.WriteFile(p, nil, 0o600)
		}
		made = append(made, p)
	}
	// Modes are set after everything exists, the deepest first.
	for i := 6 + 3*(len(made)-1); i >= 6; i -= 3 {
		mode := must(strconv.ParseUint(a[i+2], 8, 32))
		_ = os.Chmod(filepath.Join(base, a[i+1]), os.FileMode(mode))
	}

	paths := make([]string, 5)
	for i := range paths {
		paths[i] = a[1+i]
		if !strings.HasPrefix(paths[i], "/") {
			paths[i] = base + "/" + paths[i]
		}
	}

	ctx := context.Background()
	buf := &logBuffer{}
	l := newLogger(buf)
	permcheck.Check(ctx, l, paths[0], paths[1], paths[2], paths[3], paths[4])
	need := permcheck.NeedsMigration(ctx, l, paths[0], paths[4])
	permcheck.Migrate(ctx, l, paths[0], paths[1], paths[2], paths[3], paths[4])
	fmt.Fprintf(buf, "need=%t\n", need)
	for _, p := range made {
		s, statErr := os.Stat(p)
		if statErr != nil {
			fmt.Fprintf(buf, "%s gone\n", p)
		} else {
			fmt.Fprintf(buf, "%s %o\n", p, s.Mode().Perm())
		}
	}

	return buf.text(), nil
}

func removeTree(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, _ error) error {
		if d != nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}

		return nil
	})
	_ = os.RemoveAll(dir)
}

func showState(a []string) (res string, err error) {
	s, err := parseSystemctlShow(strings.NewReader(a[0]))
	if err != nil {
		return "", err
	}

	return strconv.Itoa(int(s)), nil
}

// pidFile reads the file a[0] with the contents a[1].  The file always exists,
// since the search for a process is the business of another oracle.
func pidFile(a []string) (res string, err error) {
	check(os.WriteFile(a[0], []byte(a[1]), 0o600))
	defer func() { check(os.Remove(a[0])) }()

	pid, err := getPIDFromFile(context.Background(), slogutil.NewDiscardLogger(), a[0], "AdGuardHome")
	if err != nil {
		return "", err
	}

	return strconv.Itoa(pid), nil
}

func versionResponse(_ []string) (res string, err error) {
	buf := &bytes.Buffer{}
	err = json.NewEncoder(buf).Encode(struct {
		updater.VersionInfo
		Disabled bool `json:"disabled"`
	}{Disabled: true})

	return buf.String(), err
}

// cmdLog is where the fake programs write their arguments.
const cmdLog = "/run/cmd.log"

// reader takes the arguments of a scenario one by one.
type reader struct{ a []string }

func (r *reader) next() (s string) {
	s, r.a = r.a[0], r.a[1:]

	return s
}

func (r *reader) num() (n int) { return must(strconv.Atoi(r.next())) }

func (r *reader) file() {
	p, mode, content := r.next(), must(strconv.ParseUint(r.next(), 8, 32)), r.next()
	if mode == 0 {
		check(os.MkdirAll(p, 0o755))

		return
	}

	check(os.MkdirAll(filepath.Dir(p), 0o755))
	_ = os.Remove(p)
	check(os.WriteFile(p, []byte(strings.ReplaceAll(content, "@LOG@", cmdLog)), 0o600))
	check(os.Chmod(p, os.FileMode(mode)))
}

// svcChild runs the actions of a scenario.  The package service has chosen the
// system from the files that the parent has made.
func svcChild() {
	mustBeIsolated()

	var a []string
	check(json.NewDecoder(os.Stdin).Decode(&a))
	raw := make([]string, len(a))
	for i, h := range a {
		raw[i] = string(must(hex.DecodeString(h)))
	}
	r := &reader{a: raw}

	for range r.num() {
		r.file()
	}

	name, display, desc, dir := r.next(), r.next(), r.next(), r.next()
	var args []string
	for range r.num() {
		args = append(args, r.next())
	}

	ctx := context.Background()
	buf := &logBuffer{}
	mgr := must(ossvc.NewManager(ctx, &ossvc.ManagerConfig{
		Clock:              timeutil.SystemClock{},
		Logger:             newLogger(buf),
		CommandConstructor: executil.SystemCommandConstructor{},
	}))
	sn := ossvc.ServiceName(name)

	for range r.num() {
		var err error
		res := "ok"
		switch op := r.next(); op {
		case "file":
			// The script that is about to be replaced is part of the result.
			old, _ := os.ReadFile(r.a[0])
			fmt.Fprintf(buf, "script %q\n", old)
			r.file()
		case "install":
			err = mgr.Perform(ctx, &ossvc.ActionInstall{
				ServiceName:      sn,
				DisplayName:      display,
				Description:      desc,
				WorkingDirectory: dir,
				Arguments:        args,
			})
		case "uninstall":
			err = mgr.Perform(ctx, &ossvc.ActionUninstall{ServiceName: sn})
		case "start":
			err = mgr.Perform(ctx, &ossvc.ActionStart{ServiceName: sn})
		case "stop":
			err = mgr.Perform(ctx, &ossvc.ActionStop{ServiceName: sn})
		case "restart":
			err = mgr.Perform(ctx, &ossvc.ActionRestart{ServiceName: sn})
		case "status":
			var s ossvc.Status
			s, err = mgr.Status(ctx, sn)
			res = string(s)
		default:
			panic("unknown step " + op)
		}
		if err != nil {
			res = "err " + err.Error()
		}
		fmt.Fprintf(buf, "result %s\n", res)
	}

	_, _ = os.Stdout.WriteString(buf.text())
}

func mustBeIsolated() {
	uidMap := strings.Fields(string(must(os.ReadFile("/proc/self/uid_map"))))
	if len(uidMap) == 3 && uidMap[2] == "4294967295" {
		log.Fatal("svc only runs in a user namespace")
	}
}

// svc runs a scenario on empty file systems.
func svc(a []string) (res string, err error) {
	mustBeIsolated()

	dirs := []string{"/etc", "/run", "/usr/sbin"}
	for _, d := range dirs {
		check(syscall.Mount("none", d, "tmpfs", 0, "mode=755"))
	}
	defer func() {
		for _, d := range dirs {
			check(syscall.Unmount(d, syscall.MNT_DETACH))
		}
	}()

	// The files that the system is chosen by.
	r := &reader{a: a}
	for range r.num() {
		r.file()
	}
	check(os.MkdirAll("/run/fakebin", 0o755))

	hexArgs := make([]string, len(a))
	for i, s := range a {
		hexArgs[i] = hex.EncodeToString([]byte(s))
	}

	cmd := exec.Command(must(os.Executable()), "child")
	cmd.Env = []string{"PATH=/run/fakebin"}
	cmd.Stdin = bytes.NewReader(must(json.Marshal(hexArgs)))
	cmd.Stderr = os.Stderr
	out := must(cmd.Output())

	buf := bytes.NewBuffer(out)
	cmds, _ := os.ReadFile(cmdLog)
	fmt.Fprintf(buf, "commands:\n%s", cmds)
	check(filepath.WalkDir("/etc", func(p string, d fs.DirEntry, walkErr error) error {
		check(walkErr)
		info := must(d.Info())
		switch {
		case d.Type() == fs.ModeSymlink:
			fmt.Fprintf(buf, "link %s %s\n", p, must(os.Readlink(p)))
		case d.IsDir():
			fmt.Fprintf(buf, "dir %s\n", p)
		default:
			fmt.Fprintf(buf, "file %s %o %q\n", p, info.Mode().Perm(), must(os.ReadFile(p)))
		}

		return nil
	}))

	return buf.String(), nil
}

var funcs = map[string]func(a []string) (res string, err error){
	"perm":    perm,
	"show":    showState,
	"pidfile": pidFile,
	"version": versionResponse,
	"svc":     svc,
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "child" {
		svcChild()

		return
	}

	in := bufio.NewReaderSize(os.Stdin, 1<<20)
	out := bufio.NewWriterSize(os.Stdout, 1<<20)
	for {
		line, err := in.ReadBytes('\n')
		if err != nil {
			break
		}

		var req struct {
			F string   `json:"f"`
			A []string `json:"a"`
		}
		check(json.Unmarshal(line, &req))

		a := []string{}
		for _, h := range req.A {
			a = append(a, string(must(hex.DecodeString(h))))
		}

		f, ok := funcs[req.F]
		if !ok {
			log.Fatalf("no function %q", req.F)
		}

		res, err := f(a)
		// The port shows values as text.
		valid := func(s string) string { return string([]rune(s)) }
		if err != nil {
			_, _ = fmt.Fprintf(out, "{\"err\":\"%x\"}\n", valid(err.Error()))
		} else {
			_, _ = fmt.Fprintf(out, "{\"ok\":\"%x\"}\n", valid(res))
		}

		if in.Buffered() == 0 {
			_ = out.Flush()
		}
	}

	_ = out.Flush()
}
