package main

import (
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/AdguardTeam/dnscrypt"
	"github.com/miekg/dns"
	"go.yaml.in/yaml/v4"
)

// allProtos are the protocols that a scenario uses unless it names its own.
const allProtos = "udp,tcp,dot,doh,doh1,doh3,doq,dnscrypt"

// options are the settings of the harness in a scenario file, under the key
// x-dnsdiff.
type options struct {
	Protocols []string `yaml:"protocols"`

	// Suffixes are extra domains for the random names.
	Suffixes []string `yaml:"suffixes"`

	// Stock keeps only ports, upstreams, and filters from the base.
	Stock bool `yaml:"stock"`

	// Burst sends more UDP queries than the default rate limit allows.
	Burst bool `yaml:"burst"`

	// Adverse adds names that make the upstream misbehave.
	Adverse bool `yaml:"adverse"`

	// Forwarded adds the headers of a reverse proxy to DoH requests.
	Forwarded bool `yaml:"forwarded"`

	// FastestAddr adds a fixed case with two upstreams and one usable address.
	FastestAddr bool `yaml:"fastest_addr"`

	// AgedData starts both binaries with the same Go-generated files.
	AgedData bool `yaml:"aged_data"`

	// Timeout overrides the client exchange timeout for this scenario.
	Timeout time.Duration `yaml:"timeout"`

	// SilentUDP lists last IPv4 octets (e.g. 2 for 127.0.0.2) whose UDP packets
	// are expected to be dropped silently, capping how many slow timeouts run.
	SilentUDP []byte `yaml:"silent_udp"`
}

// portNames are the ports of one server under test, in order.
var portNames = []string{
	"WEB", "DNS", "HTTPS", "DOT", "DC", "STUB", "STUB2", "DEAD", "UPWEB", "UPDNS", "UPHTTPS", "UPDOT", "UPDC",
}

// server is one running AdGuard Home with its own upstreams.
type server struct {
	ports map[string]int
	stub  *stub
	stub2 *stub
	cmd   *exec.Cmd
	ups   *exec.Cmd
	bin   string
	dir   string
	here  string
	stamp string
	opts  options
}

func (s *server) addr(p string) string { return fmt.Sprintf("127.0.0.1:%d", s.ports[p]) }

// fill replaces the placeholders in a template.
func (s *server) fill(text string) string {
	repl := []string{"{{HERE}}", s.here, "{{WORK}}", s.dir, "{{UPSTAMP}}", stampFor(s.here, s.addr("UPDC"))}
	for name, port := range s.ports {
		repl = append(repl, "{{"+name+"}}", strconv.Itoa(port))
	}

	return strings.NewReplacer(repl...).Replace(text)
}

func (s *server) read(name string) string {
	return s.fill(string(must(os.ReadFile(filepath.Join(s.here, name)))))
}

func stampFor(here, addr string) string {
	rc := &dnscrypt.ResolverConfig{}
	check(yaml.Unmarshal(must(os.ReadFile(here+"/dnscrypt.yaml")), rc))
	st := must(rc.CreateStamp(addr))

	return st.String()
}

func check(err error) {
	if err != nil {
		panic(err)
	}
}

// merge puts the changes over base.
func merge(base, changes map[string]any) {
	for k, v := range changes {
		sub, ok := v.(map[string]any)
		old, okOld := base[k].(map[string]any)
		if ok && okOld {
			merge(old, sub)
		} else {
			base[k] = v
		}
	}
}

// newServer prepares the directory and the upstreams of a server.
func newServer(bin, ref, here, scenario string, base int) (s *server) {
	s = &server{bin: bin, here: here, dir: must(os.MkdirTemp("", "dnsdiff")), ports: map[string]int{}}
	for i, p := range portNames {
		s.ports[p] = base + i
	}
	s.stamp = stampFor(here, s.addr("DC"))

	conf, changes := map[string]any{}, map[string]any{}
	check(yaml.Unmarshal([]byte(s.read("base.yaml")), &conf))
	text := s.read("scenarios/" + scenario + ".yaml")
	check(yaml.Unmarshal([]byte(text), &changes))
	extra := struct {
		Opts options `yaml:"x-dnsdiff"`
	}{}
	check(yaml.Unmarshal([]byte(text), &extra))
	s.opts = extra.Opts
	delete(changes, "x-dnsdiff")
	if s.opts.Stock {
		keep := map[string]any{}
		for _, k := range []string{"bind_hosts", "port", "bootstrap_dns", "upstream_dns", "local_ptr_upstreams"} {
			keep[k] = conf["dns"].(map[string]any)[k]
		}
		conf["dns"] = keep
		for _, k := range []string{"querylog", "statistics", "clients", "filtering"} {
			delete(conf, k)
		}
	}
	merge(conf, changes)
	check(os.WriteFile(s.dir+"/AdGuardHome.yaml", must(yaml.Marshal(conf)), 0o600))
	check(os.WriteFile(s.dir+"/upstreams.txt", []byte(s.read("upstreams.txt")), 0o600))
	check(os.MkdirAll(s.dir+"/data/filters", 0o700))
	for _, f := range must(filepath.Glob(here + "/lists/*.txt")) {
		check(os.WriteFile(filepath.Join(s.dir, "data/filters", filepath.Base(f)), must(os.ReadFile(f)), 0o600))
	}

	var modify, modify2 func(*dns.Msg)
	if s.opts.FastestAddr {
		modify = func(m *dns.Msg) { fastestAnswer(m, false) }
		modify2 = func(m *dns.Msg) { fastestAnswer(m, true) }
	}
	s.stub = runStub(s.addr("STUB"), true, modify)
	s.stub2 = runStub(s.addr("STUB2"), false, modify2)
	if strings.Contains(string(must(os.ReadFile(here+"/scenarios/"+scenario+".yaml"))), "{{UPDOT}}") {
		s.startUpstream(ref)
	}

	return s
}

// startUpstream runs the reference binary as the encrypted upstream.
func (s *server) startUpstream(ref string) {
	dir := s.dir + "/upstream"
	check(os.MkdirAll(dir, 0o700))
	text := string(must(os.ReadFile(s.here + "/upstream.yaml")))
	for _, p := range []string{"WEB", "DNS", "HTTPS", "DOT", "DC"} {
		text = strings.ReplaceAll(text, "{{"+p+"}}", "{{UP"+p+"}}")
	}
	check(os.WriteFile(dir+"/AdGuardHome.yaml", []byte(s.fill(text)), 0o600))
	s.ups = s.launch(ref, dir, dir+"/log", "UPDNS")
}

// launch starts a binary and waits until it answers over TCP.
func (s *server) launch(bin, dir, logName, port string) (cmd *exec.Cmd) {
	logf := must(os.OpenFile(logName, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600))
	defer func() { _ = logf.Close() }()
	cmd = exec.Command(bin, "-c", dir+"/AdGuardHome.yaml", "-w", dir, "--no-check-update", "--no-permcheck")
	cmd.Stdout, cmd.Stderr = logf, logf
	// Trust the test certificate of the encrypted upstream.
	cmd.Env = append(os.Environ(), "SSL_CERT_FILE="+s.here+"/../../app-inputs/cert.pem")
	cmd.SysProcAttr = &syscall.SysProcAttr{Pdeathsig: syscall.SIGKILL}
	check(cmd.Start())
	m := new(dns.Msg)
	m.SetQuestion("ready.example.", dns.TypeNS)
	raw := must(m.Pack())
	for range 200 {
		c := &streamClient{addr: s.addr(port)}
		_, err := c.exchange(raw)
		if err == nil {
			return cmd
		}
		time.Sleep(25 * time.Millisecond)
	}
	panic(fmt.Sprintf("%s did not start:\n%s", bin, bytes.TrimSpace(must(os.ReadFile(logName)))))
}

func (s *server) start() { s.cmd = s.launch(s.bin, s.dir, s.dir+"/log", "DNS") }

// stop asks the server to exit and reports a bad exit.
func (s *server) stop() (problem string) {
	_ = s.cmd.Process.Signal(syscall.SIGTERM)
	done := make(chan error, 1)
	go func() { done <- s.cmd.Wait() }()
	select {
	case err := <-done:
		return fmt.Sprint(err)
	case <-time.After(10 * time.Second):
		_ = s.cmd.Process.Kill()

		return "did not stop on SIGTERM"
	}
}

// close stops the upstreams.
func (s *server) close() {
	if s.ups != nil {
		_ = s.ups.Process.Kill()
		_ = s.ups.Wait()
	}
	s.stub.close()
	s.stub2.close()
}

// hidePorts replaces the port numbers of the server with their names.
func (s *server) hidePorts(text string) string {
	text = strings.ReplaceAll(text, stampFor(s.here, s.addr("UPDC")), "UPSTAMP")
	for name, port := range s.ports {
		text = strings.ReplaceAll(text, strconv.Itoa(port), name)
	}

	return strings.ReplaceAll(text, s.dir, "WORK")
}

// hideAddrs is like hidePorts, but keeps numbers that are JSON values.
func (s *server) hideAddrs(text string) string {
	text = strings.ReplaceAll(text, stampFor(s.here, s.addr("UPDC")), "UPSTAMP")
	for name, port := range s.ports {
		for _, host := range []string{"127.0.0.1", "dns.example.com"} {
			text = strings.ReplaceAll(text, fmt.Sprintf("%s:%d", host, port), host+":"+name)
		}
	}

	return strings.ReplaceAll(text, s.dir, "WORK")
}
