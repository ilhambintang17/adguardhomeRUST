package main

import (
	"bytes"
	"context"
	"fmt"
	"log/slog"
	"os"
	"reflect"
	"strings"
	"unsafe"

	"github.com/AdguardTeam/golibs/netutil/arp"
	"github.com/AdguardTeam/golibs/osutil"
	"github.com/AdguardTeam/golibs/osutil/executil"
	"github.com/AdguardTeam/golibs/testutil/fakeos/fakeexec"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"arp": queryARP,
	})
}

// exitError is the error of a command with an exit code.
type exitError int

func (e exitError) Error() (s string) { return fmt.Sprintf("exit status %d", int(e)) }

func (e exitError) ExitCode() (code osutil.ExitCode) { return int(e) }

// newRunner returns a constructor of commands with the given outputs and exit
// codes.
func newRunner(out map[string][]byte, codes map[string]int64) (c executil.CommandConstructor) {
	return &fakeexec.CommandConstructor{
		OnNew: func(_ context.Context, conf *executil.CommandConfig) (c executil.Command, err error) {
			cmd := fakeexec.NewCommand()
			cmd.OnStart = func(_ context.Context) (err error) {
				_, err = conf.Stdout.Write(out[conf.Path])

				return err
			}
			cmd.OnWait = func(_ context.Context) (err error) {
				if code := codes[conf.Path]; code != 0 {
					return exitError(code)
				}

				return nil
			}

			return cmd, nil
		},
	}
}

// queryARP returns the neighbors and the debug messages.  The arguments are the
// name and the contents of the release file, whether the file with the ARP table
// exists, its contents, and the output and the exit code of arp and of ip.
func queryARP(a args) (res string, err error) {
	ctx := context.Background()
	dir := must(os.MkdirTemp(tempDir, ""))
	defer func() { _ = os.RemoveAll(dir) }()

	writeTree(dir, a[:2])
	if a.str(2) == "true" {
		writeTree(dir, args{[]byte("proc/net/arp"), a[3]})
	}

	buf := &bytes.Buffer{}
	l := newLegacy(buf, slog.LevelDebug)
	s := arp.NewSystem(ctx, &arp.SystemConfig{
		Logger: l,
		CmdCons: newRunner(
			map[string][]byte{"arp": a[4], "ip": a[6]},
			map[string]int64{"arp": a.int(5), "ip": a.int(7)},
		),
	})
	setField(s, "rootPath", dir)

	// The constructor has looked at the files of this system.
	buf.Reset()
	setField(s, "isOpenWrt", isOpenWrt(ctx, l, dir))

	sb := &strings.Builder{}
	t, err := s.Table(ctx)
	if t != nil {
		for _, n := range t.Neighbors {
			_, _ = fmt.Fprintf(sb, "%q %s %s\n", n.Name, n.IP, n.MAC)
		}
	}

	log := numbersRe.ReplaceAllString(buf.String(), "")

	return hideDir(fmt.Sprintf("%s%v\n%s", sb, err, log), dir), nil
}

// setField sets an unexported field.
func setField[T any](s *arp.System, name string, val T) {
	f := reflect.ValueOf(s).Elem().FieldByName(name)
	*(*T)(unsafe.Pointer(f.UnsafeAddr())) = val
}
