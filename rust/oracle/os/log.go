package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"hash/crc32"
	"io"
	stdlog "log"
	"log/slog"
	"log/syslog"
	"math"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	aglog "github.com/AdguardTeam/golibs/log"
	"github.com/AdguardTeam/golibs/logutil/slogutil"
	"gopkg.in/natefinch/lumberjack.v2"
)

func init() {
	register(map[string]func(a args) (res string, err error){
		"log":        logAdGuard,
		"log_go":     logGoDefault,
		"log_lines":  logLines,
		"log_rotate": logRotate,
		"syslog":     logSyslog,
	})
}

// numbersRe matches the process and goroutine numbers.
var numbersRe = regexp.MustCompile(`(?m)^[0-9]+#[0-9]+ `)

var levels = []slog.Level{
	slogutil.LevelTrace,
	slog.LevelDebug,
	slog.LevelInfo,
	slog.LevelWarn,
	slog.LevelError,
}

// errText is an error with any text.
type errText string

func (e errText) Error() (s string) { return string(e) }

func parseValue(a args, i int) (v any) {
	switch kind := a.str(i); kind {
	case "str":
		return a.str(i + 1)
	case "bytes":
		return a[i+1]
	case "int":
		return a.int(i + 1)
	case "uint":
		return uint64(a.int(i + 1))
	case "float":
		return math.Float64frombits(uint64(a.int(i + 1)))
	case "bool":
		return a.str(i+1) == "true"
	case "dur":
		return time.Duration(a.int(i + 1))
	case "err":
		return errText(a.str(i + 1))
	case "nil":
		return nil
	default:
		panic(kind)
	}
}

// logAll creates derived loggers and logs a message.  The arguments are the
// level, the message, and groups of four: what to do ("with" starts a new
// logger, "and" adds to the last one, "log" adds to the message), the key, the
// type of the value, and the value.
func logAll(l *slog.Logger, a args) {
	lvl := levels[a.int(0)]
	msg := a.str(1)

	var logger, record []any
	for i := 2; i < len(a); i += 4 {
		k, v := a.str(i+1), parseValue(a, i+2)
		switch op := a.str(i); op {
		case "with":
			l = l.With(logger...)
			logger = []any{k, v}
		case "and":
			logger = append(logger, k, v)
		case "log":
			record = append(record, k, v)
		default:
			panic(op)
		}
	}

	l.With(logger...).Log(context.Background(), lvl, msg, record...)
}

// newLegacy returns a logger like the one of AdGuard Home but without the time.
func newLegacy(buf *bytes.Buffer, lvl slog.Level) (l *slog.Logger) {
	aglog.SetOutput(buf)
	aglog.SetFlags(0)
	aglog.SetLevel(aglog.INFO)
	if lvl < slog.LevelInfo {
		aglog.SetLevel(aglog.DEBUG)
	}

	return slogutil.New(&slogutil.Config{
		Format:       slogutil.FormatAdGuardLegacy,
		Level:        lvl,
		AddTimestamp: true,
	})
}

// logAdGuard is like logAll, but the first argument is the lowest level to log.
func logAdGuard(a args) (res string, err error) {
	buf := &bytes.Buffer{}
	logAll(newLegacy(buf, levels[a.int(0)]), a[1:])

	return numbersRe.ReplaceAllString(buf.String(), ""), nil
}

func logGoDefault(a args) (res string, err error) {
	buf := &bytes.Buffer{}
	stdlog.SetOutput(buf)
	stdlog.SetFlags(0)
	slog.SetLogLoggerLevel(slogutil.LevelTrace)
	logAll(slog.Default(), a)

	return buf.String(), nil
}

func logLines(a args) (res string, err error) {
	buf := &bytes.Buffer{}
	l := newLegacy(buf, slog.LevelInfo)
	slogutil.PrintLines(context.Background(), l, slog.LevelInfo, a.str(0), a.str(1))

	return buf.String(), nil
}

// timeRe matches the time in the names of old log files.
var timeRe = regexp.MustCompile(`[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}-[0-9]{2}-[0-9]{2}\.[0-9]{3}`)

// logRotate writes to a log file and returns the resulting files.  The
// arguments are the maximum size, the maximum age, the maximum number of old
// files, whether to compress, the files that exist with a colon and the size
// after each name, and then the lengths of the messages.
func logRotate(a args) (res string, err error) {
	dir := must(os.MkdirTemp(tempDir, ""))
	defer func() { _ = os.RemoveAll(dir) }()
	for _, f := range strings.Fields(a.str(4)) {
		name, size, _ := strings.Cut(f, ":")
		n := int(args{[]byte(size)}.int(0))
		err = os.WriteFile(filepath.Join(dir, name), make([]byte, n), 0o640)
		if err != nil {
			return "", err
		}
	}

	l := newLegacy(&bytes.Buffer{}, slog.LevelInfo)
	out := &lumberjack.Logger{
		Filename:   filepath.Join(dir, "sub.dir", "agh.log"),
		MaxSize:    int(a.int(0)),
		MaxAge:     int(a.int(1)),
		MaxBackups: int(a.int(2)),
		Compress:   a.str(3) == "true",
	}
	if a.str(4) != "" {
		out.Filename = filepath.Join(dir, "agh.log")
	}
	aglog.SetOutput(out)

	for i := 5; i < len(a); i++ {
		l.Info(strings.Repeat("x", int(a.int(i))))

		// The names of old files have milliseconds.
		time.Sleep(2 * time.Millisecond)
	}

	// The old files are cleaned up in the background.
	time.Sleep(300 * time.Millisecond)
	err = out.Close()
	if err != nil {
		return "", err
	}

	var lines []string
	for _, e := range must(os.ReadDir(filepath.Dir(out.Filename))) {
		info := must(e.Info())
		content := contentSum(filepath.Join(filepath.Dir(out.Filename), e.Name()))

		name := e.Name()
		if t := timeRe.FindString(name); t > "2025" {
			name = strings.Replace(name, t, "NOW", 1)
		}
		lines = append(lines, fmt.Sprintf("%s %s %s", name, info.Mode(), content))
	}

	return strings.Join(lines, "\n"), nil
}

// contentSum returns the length and the checksum of the data in a file, after
// decompression.  Compressed files of another compressor differ, their data
// must not.
func contentSum(path string) (res string) {
	data := must(os.ReadFile(path))
	if strings.HasSuffix(path, ".gz") {
		r, err := gzip.NewReader(bytes.NewReader(data))
		if err == nil {
			data, err = io.ReadAll(r)
		}

		if err != nil {
			return "not gzip"
		}
	}

	return fmt.Sprintf("%d %08x", len(data), crc32.ChecksumIEEE(data))
}

var syslogHdrRe = regexp.MustCompile(`^<([0-9]+)>[A-Z][a-z]{2} [ 0-9][0-9] [0-9]{2}:[0-9]{2}:[0-9]{2} ([^\[]+)\[[0-9]+\]: `)

func logSyslog(a args) (res string, err error) {
	// The length of a socket path is limited, so TMPDIR is not used.
	dir := must(os.MkdirTemp("/tmp", "agh-os-sl-"))
	defer func() { _ = os.RemoveAll(dir) }()

	sockPath := filepath.Join(dir, "log.sock")
	pc, err := net.ListenPacket("unixgram", sockPath)
	if err != nil {
		return "", err
	}
	defer func() { _ = pc.Close() }()

	w, err := syslog.Dial("unixgram", sockPath, syslog.LOG_NOTICE|syslog.LOG_USER, a.str(0))
	if err != nil {
		return "", err
	}
	defer func() { _ = w.Close() }()

	l := newLegacy(&bytes.Buffer{}, slog.LevelInfo)
	aglog.SetOutput(w)
	l.Info(a.str(1))

	buf := make([]byte, 4096)
	_ = pc.SetReadDeadline(time.Now().Add(time.Second))
	n, _, err := pc.ReadFrom(buf)
	if err != nil {
		return "", err
	}

	pkt := string(buf[:n])
	pkt = syslogHdrRe.ReplaceAllString(pkt, "<$1>STAMP $2[PID]: ")

	return pkt, nil
}
