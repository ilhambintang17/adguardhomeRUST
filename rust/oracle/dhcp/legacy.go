package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
)

// The shipped application serves DHCP with internal/dhcpd, whose packet
// handlers are unexported.  The "legacy" operation therefore builds a test
// binary of that package with legacy/harness.go.overlay mapped into it.  No
// tracked file under internal/ changes.

// legacyBinary is the harness binary shared by all requests of the process.
type legacyBinary struct {
	mu   sync.Mutex
	dir  string
	path string
}

var legacy legacyBinary

func (b *legacyBinary) build(ctx context.Context) (path string, err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.path != "" {
		return b.path, nil
	}

	gomod, err := exec.CommandContext(ctx, "go", "env", "GOMOD").Output()
	if err != nil {
		return "", fmt.Errorf("finding module: %w", err)
	}
	root := filepath.Dir(strings.TrimSpace(string(gomod)))

	b.dir, err = os.MkdirTemp("", "agh-dhcp-legacy-bin-")
	if err != nil {
		return "", err
	}

	overlay, err := json.Marshal(map[string]any{"Replace": map[string]string{
		filepath.Join(root, "internal/dhcpd/zz_oracle_internal_test.go"): filepath.Join(
			root,
			"rust/oracle/dhcp/legacy/harness.go.overlay",
		),
	}})
	if err != nil {
		return "", err
	}

	overlayPath := filepath.Join(b.dir, "overlay.json")
	if err = os.WriteFile(overlayPath, overlay, 0o600); err != nil {
		return "", err
	}

	bin := filepath.Join(b.dir, "dhcpd.test")
	cmd := exec.CommandContext(ctx, "go", "test", "-c", "-overlay", overlayPath, "-o", bin, "./internal/dhcpd")
	cmd.Dir = root
	if out, buildErr := cmd.CombinedOutput(); buildErr != nil {
		return "", fmt.Errorf("building legacy harness: %w: %s", buildErr, out)
	}
	b.path = bin

	return bin, nil
}

func (b *legacyBinary) close() (err error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.dir == "" {
		return nil
	}
	err = os.RemoveAll(b.dir)
	b.dir, b.path = "", ""

	return err
}

// executeLegacy passes one request line to the harness and returns its "ok"
// value.
func executeLegacy(ctx context.Context, line []byte) (v any, err error) {
	bin, err := legacy.build(ctx)
	if err != nil {
		return nil, err
	}

	cmd := exec.CommandContext(ctx, bin, "-test.run=^TestOracleLegacy$")
	cmd.Env = append(os.Environ(), "AGH_DHCP_LEGACY_ORACLE=1", "TZ=UTC")
	cmd.Stdin = bytes.NewReader(append(bytes.Clone(line), '\n'))
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("running legacy harness: %w: %s%s", err, out, stderr.Bytes())
	}

	var ans struct {
		OK  json.RawMessage `json:"ok"`
		Err string          `json:"err"`
	}
	if err = json.Unmarshal(out, &ans); err != nil {
		return nil, fmt.Errorf("decoding legacy answer: %w", err)
	}
	if ans.Err != "" {
		return nil, fmt.Errorf("%s", ans.Err)
	}

	return ans.OK, nil
}
