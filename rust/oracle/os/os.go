package main

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/aghhttp"
	"github.com/AdguardTeam/AdGuardHome/internal/aghos"
	"github.com/AdguardTeam/AdGuardHome/internal/aghrenameio"
	"github.com/AdguardTeam/AdGuardHome/internal/version"
	"github.com/AdguardTeam/golibs/osutil/executil"
	"github.com/c2h5oh/datasize"
	"github.com/google/renameio/v2/maybe"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"errno": func(a args) (res string, err error) {
			return syscall.Errno(a.int(0)).Error(), nil
		},
		"exec":   runCommand,
		"fields": func(a args) (res string, err error) { return fmt.Sprintf("%q", strings.Fields(a.str(0))), nil },
		"lines":  scanLines,
		"ps":     parsePS,
		"group":  lookupGroup,
		"user":   lookupUser,
		"match": func(a args) (res string, err error) {
			ok, err := path.Match(a.str(0), a.str(1))

			return strconv.FormatBool(ok), err
		},
		"walk":            walk,
		"json_time":       jsonTime,
		"json_duration":   jsonDuration,
		"format_time":     formatTime,
		"format_duration": formatDuration,
		"maybe_write":     maybeWrite,
		"pending_write":   pendingWrite,
		"version":         versionText,
	})
}

func itoa[T ~int | ~int64 | ~uint64](n T) (s string) { return fmt.Sprint(n) }

func runCommand(a args) (res string, err error) {
	ctx := context.Background()
	limit := datasize.ByteSize(a.int(0))
	err = executil.RunWithPeek(ctx, executil.SystemCommandConstructor{}, limit, a.str(1), a.strs(2)...)
	code, ok := executil.ExitCodeFromError(err)

	return fmt.Sprintf("%v %v %v", err, code, ok), nil
}

func scanLines(a args) (res string, err error) {
	var lines []string
	s := bufio.NewScanner(bytes.NewReader(a[0]))
	for s.Scan() {
		lines = append(lines, s.Text())
	}

	return fmt.Sprintf("%q %v", lines, s.Err()), nil
}

func parsePS(a args) (res string, err error) {
	var ignore []int
	for _, s := range a.strs(2) {
		ignore = append(ignore, must(strconv.Atoi(s)))
	}

	largest, num, err := parsePSOutput(bytes.NewReader(a[0]), a.str(1), ignore)
	if err != nil {
		return "", err
	}

	return fmt.Sprintf("%d %d", largest, num), nil
}

func lookupGroup(a args) (res string, err error) {
	g, err := findGroupName(a.str(1), bytes.NewReader(a[0]))
	if err != nil {
		return "", err
	} else if g == nil {
		return "", fmt.Errorf("group: unknown group %s", a.str(1))
	}

	// AdGuard Home needs the number.
	return itoa(must(strconv.Atoi(g.Gid))), nil
}

func lookupUser(a args) (res string, err error) {
	u, err := findUsername(a.str(1), bytes.NewReader(a[0]))
	if err != nil {
		return "", err
	} else if u == nil {
		return "", fmt.Errorf("user: unknown user %s", a.str(1))
	}

	return itoa(must(strconv.Atoi(u.Uid))), nil
}

// writeTree writes files into dir.  The arguments are pairs of a path and the
// contents.  A path with a slash at the end is a directory.
func writeTree(dir string, a args) {
	for i := 0; i+1 < len(a); i += 2 {
		p := filepath.Join(dir, a.str(i))
		if strings.HasSuffix(a.str(i), "/") {
			_ = os.MkdirAll(p, 0o700)

			continue
		}

		_ = os.MkdirAll(filepath.Dir(p), 0o700)
		_ = os.WriteFile(p, a[i+1], 0o600)
	}
}

// walk walks files whose contents are the patterns to add, one on each line.
// The line "stop" stops the walk and "fail" returns an error.  The first argument
// is the initial patterns, also one on each line.
func walk(a args) (res string, err error) {
	dir := must(os.MkdirTemp(tempDir, ""))
	writeTree(dir, a[1:])

	var visited []string
	fw := aghos.FileWalker(func(r io.Reader) (patterns []string, cont bool, err error) {
		data := string(must(io.ReadAll(r)))
		visited = append(visited, data)
		switch data {
		case "stop":
			return nil, false, nil
		case "fail":
			return nil, false, fmt.Errorf("failed")
		default:
			return strings.Split(data, "\n"), true, nil
		}
	})

	ok, err := fw.Walk(os.DirFS(dir), strings.Split(a.str(0), "\n")...)

	return hideDir(fmt.Sprintf("%q %v %v", visited, ok, err), dir), nil
}

func jsonTime(a args) (res string, err error) {
	var t aghhttp.JSONTime
	err = t.UnmarshalJSON(a[0])

	return itoa(time.Time(t).UnixNano()), err
}

func jsonDuration(a args) (res string, err error) {
	var d aghhttp.JSONDuration
	err = d.UnmarshalJSON(a[0])

	return itoa(int64(d)), err
}

func formatTime(a args) (res string, err error) {
	b, err := aghhttp.JSONTime(time.Unix(0, a.int(0))).MarshalJSON()

	return string(b), err
}

func formatDuration(a args) (res string, err error) {
	b, err := aghhttp.JSONDuration(a.int(0)).MarshalJSON()

	return string(b), err
}

// describe returns the type, the permissions, and the contents of a file.
func describe(p string) (s string) {
	info, err := os.Lstat(p)
	if err != nil {
		return "none"
	}

	data, _ := os.ReadFile(p)

	return fmt.Sprintf("%s %q", info.Mode(), data)
}

// prepare makes a directory with files of different types.
func prepare() (dir string) {
	dir = must(os.MkdirTemp(tempDir, ""))
	for name, perm := range map[string]os.FileMode{"loose": 0o664, "strict": 0o400, "target": 0o640} {
		p := filepath.Join(dir, name)
		_ = os.WriteFile(p, []byte(name), 0o600)
		_ = os.Chmod(p, perm)
	}
	_ = os.Mkdir(filepath.Join(dir, "dir"), 0o700)
	_ = os.Symlink("target", filepath.Join(dir, "link"))

	return dir
}

func maybeWrite(a args) (res string, err error) {
	dir := prepare()
	p := filepath.Join(dir, a.str(0))
	err = maybe.WriteFile(p, a[2], os.FileMode(a.int(1)))
	err = hideTempName(err, dir, p)

	return fmt.Sprintf("%s %s %v", describe(p), describe(filepath.Join(dir, "target")), err), nil
}

func pendingWrite(a args) (res string, err error) {
	dir := prepare()
	p := filepath.Join(dir, a.str(0))
	f, err := aghrenameio.NewPendingFile(p, os.FileMode(a.int(1)))
	if err != nil {
		return fmt.Sprint(hideTempName(err, dir, p)), nil
	}

	_, err = f.Write(a[2])
	if err == nil && a.str(3) != "" {
		err = fmt.Errorf("%s", a.str(3))
	}

	err = aghrenameio.WithDeferredCleanup(err, f)
	err = hideTempName(err, dir, p)
	num := len(must(os.ReadDir(dir)))

	return fmt.Sprintf("%s %v %d", describe(p), err, num), nil
}

// hideTempName removes the names that are different each time.
func hideTempName(err error, dir, p string) (res error) {
	if err == nil {
		return nil
	}

	msg := err.Error()
	tmp := filepath.Join(filepath.Dir(p), "."+filepath.Base(p))
	if before, after, ok := strings.Cut(msg, tmp); ok {
		msg = before + tmp + "RANDOM" + strings.TrimLeft(after, "0123456789")
	}

	return fmt.Errorf("%s", hideDir(msg, dir))
}

func versionText(a args) (res string, err error) {
	versionVersion = a.str(1)
	versionChannel = a.str(2)
	versionCommitTime = a.str(3)
	versionGOARM = a.str(4)
	versionGOMIPS = a.str(5)
	time.Local = must(time.LoadLocation(a.str(6)))

	// The port has another compiler and other dependencies.
	res, _, _ = strings.Cut(version.Verbose(uint(a.int(0))), "Dependencies:")

	return strings.Replace(res, "Go version: "+runtime.Version(), "COMPILER", 1), nil
}
