// Command profile_oracle runs live Go home, DNS admin, and filtering handlers through local
// test muxes, without changing files under internal/.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
)

func main() {
	if err := run(context.Background()); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

func run(ctx context.Context) (err error) {
	root, err := os.Getwd()
	if err != nil {
		return fmt.Errorf("get working directory: %w", err)
	}
	if _, err = os.Stat(filepath.Join(root, "go.mod")); err != nil {
		return fmt.Errorf("run from repository root: %w", err)
	}

	tempDir, err := os.MkdirTemp("", "agh-home-profile-oracle-")
	if err != nil {
		return fmt.Errorf("create overlay directory: %w", err)
	}
	defer func() {
		if removeErr := os.RemoveAll(tempDir); err == nil && removeErr != nil {
			err = fmt.Errorf("remove overlay directory: %w", removeErr)
		}
	}()

	virtualTest := filepath.Join(root, "internal", "home", "zz_oracle_home_profile_test.go")
	replacement := filepath.Join(root, "rust", "oracle", "home", "profile_overlay.go.overlay")
	virtualDNSTest := filepath.Join(root, "internal", "dnsforward", "zz_oracle_dns_admin_test.go")
	dnsReplacement := filepath.Join(root, "rust", "oracle", "home", "dns_admin_overlay.go.overlay")
	virtualFilteringTest := filepath.Join(root, "internal", "filtering", "zz_oracle_filtering_routes_test.go")
	filteringReplacement := filepath.Join(root, "rust", "oracle", "home", "filtering_routes_overlay.go.overlay")
	overlayData, err := json.Marshal(struct {
		Replace map[string]string `json:"Replace"`
	}{Replace: map[string]string{
		virtualTest:          replacement,
		virtualDNSTest:       dnsReplacement,
		virtualFilteringTest: filteringReplacement,
	}})
	if err != nil {
		return fmt.Errorf("marshal Go overlay: %w", err)
	}
	overlayPath := filepath.Join(tempDir, "overlay.json")
	if err = os.WriteFile(overlayPath, overlayData, 0o600); err != nil {
		return fmt.Errorf("write Go overlay: %w", err)
	}

	cmd := exec.CommandContext(
		ctx,
		"go",
		"test",
		"-count=1",
		"-v",
		"-overlay",
		overlayPath,
		"-run",
		"^(TestHomeProfileOracle|TestHomeAuthOracle|TestHomeClientsOracle|TestDNSAdminOracle|TestHomeFilteringRoutesOracle|TestWeb_HandleGetProfile|TestWeb_HandlePutProfile|TestAuthMiddlewareDefault|TestAuthMiddlewareDefault_public|TestAuth_ServeHTTP_logout|TestClientsContainer_HandleAddClient|TestClientsContainer_HandleDelClient|TestClientsContainer_HandleUpdateClient|TestClientsContainer_HandleSearchClient|TestDNSFilter_handleSettings|TestDNSFilter_handleSafeBrowsingStatus|TestDNSFilter_handleParentalStatus|TestDNSFilter_HandleRewriteHTTP|TestDNSFilter_HandleRewriteHTTP_errors|TestDNSFilter_HandleRewriteSettings)$",
		"./internal/home",
		"./internal/dnsforward",
		"./internal/filtering",
	)
	cmd.Dir = root
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	cmd.Env = append(os.Environ(),
		"AGH_HOME_PROFILE_ORACLE=1",
		"AGH_HOME_PROFILE_CASES="+filepath.Join(root, "rust", "oracle", "home", "profile_cases.jsonl"),
		"AGH_HOME_AUTH_ORACLE=1",
		"AGH_HOME_AUTH_CASES="+filepath.Join(root, "rust", "oracle", "home", "auth_cases.jsonl"),
		"AGH_HOME_CLIENTS_ORACLE=1",
		"AGH_HOME_CLIENTS_CASES="+filepath.Join(root, "rust", "oracle", "home", "client_cases.jsonl"),
		"AGH_DNS_ADMIN_ORACLE=1",
		"AGH_DNS_ADMIN_CASES="+filepath.Join(root, "rust", "oracle", "home", "dns_admin_cases.jsonl"),
		"AGH_HOME_FILTERING_ROUTES_ORACLE=1",
		"AGH_HOME_FILTERING_ROUTES_CASES="+filepath.Join(root, "rust", "oracle", "home", "filtering_routes_cases.jsonl"),
	)
	if err = cmd.Run(); err != nil {
		return fmt.Errorf("run Go home, DNS admin, and filtering route oracles: %w", err)
	}

	return nil
}
