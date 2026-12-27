package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing/fstest"
	"time"

	"github.com/AdguardTeam/AdGuardHome/internal/home"
)

// homeChildEnv makes the current executable run the production AdGuard Home
// entry point.  home.Main is the only exported way to load and rewrite the home
// configuration.
const homeChildEnv = "AGH_CONFIG_ORACLE_HOME"

// runHomeChild runs AdGuard Home and returns true if the process was started as
// the home_config child.
func runHomeChild() (ok bool) {
	if os.Getenv(homeChildEnv) != "1" {
		return false
	}

	home.Main(fstest.MapFS{})

	return true
}

// freePort returns a loopback port that is currently free for both TCP and UDP.
func freePort() (port string, err error) {
	for range 20 {
		l, lErr := net.Listen("tcp", "127.0.0.1:0")
		if lErr != nil {
			return "", lErr
		}
		addr := l.Addr().String()
		u, uErr := net.ListenPacket("udp", addr)
		_ = l.Close()
		if uErr != nil {
			continue
		}
		_ = u.Close()

		_, port, err = net.SplitHostPort(addr)

		return port, err
	}

	return "", errors.New("no free loopback port")
}

// runHomeConfig loads body with the production startup code and returns the
// configuration file as rewritten by it.  body uses the {{WEB_PORT}} and
// {{DNS_PORT}} placeholders, which are restored in the output, and must keep
// every listener and upstream on 127.0.0.1 and every filter list empty.
func runHomeConfig(body []byte) (res any, err error) {
	dir, err := os.MkdirTemp("", "agh-config-home-")
	if err != nil {
		return nil, err
	}
	defer func() { err = errors.Join(err, os.RemoveAll(dir)) }()

	webPort, err := freePort()
	if err != nil {
		return nil, err
	}
	dnsPort, err := freePort()
	if err != nil {
		return nil, err
	}

	in := strings.NewReplacer("{{WEB_PORT}}", webPort, "{{DNS_PORT}}", dnsPort).Replace(string(body))
	confPath := filepath.Join(dir, "AdGuardHome.yaml")
	if err = os.WriteFile(confPath, []byte(in), 0o600); err != nil {
		return nil, err
	}

	exe, err := os.Executable()
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()

	logs := &bytes.Buffer{}
	cmd := exec.CommandContext(ctx, exe, "-c", confPath, "-w", dir, "--no-check-update", "--no-permcheck")
	cmd.Env = append(os.Environ(), homeChildEnv+"=1")
	cmd.Stdout, cmd.Stderr = logs, logs
	if err = cmd.Start(); err != nil {
		return nil, err
	}
	exited := make(chan error, 1)
	go func() { exited <- cmd.Wait() }()

	// The configuration is rewritten before the web server starts listening.
	for {
		conn, dialErr := net.DialTimeout("tcp", "127.0.0.1:"+webPort, time.Second)
		if dialErr == nil {
			_ = conn.Close()

			break
		}

		select {
		case waitErr := <-exited:
			return nil, fmt.Errorf("home exited: %v: %s", waitErr, logs)
		case <-time.After(20 * time.Millisecond):
		}
	}

	out, err := os.ReadFile(confPath)
	if err != nil {
		return nil, err
	}

	if err = cmd.Process.Signal(syscall.SIGTERM); err != nil {
		return nil, err
	}
	<-exited

	web, err := strconv.Atoi(webPort)
	if err != nil {
		return nil, err
	}
	out = bytes.ReplaceAll(out, fmt.Appendf(nil, "127.0.0.1:%d\n", web), []byte("127.0.0.1:{{WEB_PORT}}\n"))
	out = bytes.ReplaceAll(out, []byte("  port: "+dnsPort+"\n"), []byte("  port: {{DNS_PORT}}\n"))
	out = bytes.ReplaceAll(out, []byte(dir), []byte("{{WORK_DIR}}"))

	return map[string]any{"body": out}, nil
}
